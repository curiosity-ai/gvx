// Port of pkg/tcpip/ports/ports.go and flags.go.
//
// Go nests maps of value types (FlagCounter) and writes copies back. The port
// keeps the same nesting with Dictionary and updates counters in place.
// sync.RWMutex becomes ReaderWriterLockSlim until pkg/sync lands.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Tcpip.Ports;

/// <summary>Socket reuse flags of a reservation (ports.Flags).</summary>
public struct Flags : IEquatable<Flags>
{
    /// <summary>UDP SO_REUSEADDR.</summary>
    public bool MostRecent;

    /// <summary>SO_REUSEPORT. Takes precedence over MostRecent.</summary>
    public bool LoadBalanced;

    /// <summary>TCP SO_REUSEADDR.</summary>
    public bool TupleOnly;

    /// <summary>The flags as a bit set.</summary>
    public readonly BitFlags Bits()
    {
        BitFlags rf = 0;
        if (MostRecent)
        {
            rf |= BitFlags.MostRecentFlag;
        }
        if (LoadBalanced)
        {
            rf |= BitFlags.LoadBalancedFlag;
        }
        if (TupleOnly)
        {
            rf |= BitFlags.TupleOnlyFlag;
        }
        return rf;
    }

    /// <summary>The effective flags: LoadBalanced clears MostRecent.</summary>
    public readonly Flags Effective()
    {
        Flags e = this;
        if (e.LoadBalanced && e.MostRecent)
        {
            e.MostRecent = false;
        }
        return e;
    }

    public readonly bool Equals(Flags other) => MostRecent == other.MostRecent && LoadBalanced == other.LoadBalanced && TupleOnly == other.TupleOnly;

    public override readonly bool Equals(object? obj) => obj is Flags f && Equals(f);

    public override readonly int GetHashCode() => (int)Bits();

    public static bool operator ==(Flags a, Flags b) => a.Equals(b);

    public static bool operator !=(Flags a, Flags b) => !a.Equals(b);
}

/// <summary>A bit set form of <see cref="Flags"/> (ports.BitFlags).</summary>
[Flags]
#pragma warning disable CA1711 // The Go name ends in Flags.
public enum BitFlags : uint
#pragma warning restore CA1711
{
    /// <summary>Flags.MostRecent.</summary>
    MostRecentFlag = 1,

    /// <summary>Flags.LoadBalanced.</summary>
    LoadBalancedFlag = 2,

    /// <summary>Flags.TupleOnly.</summary>
    TupleOnlyFlag = 4,

    /// <summary>Mask of every valid flag.</summary>
    FlagMask = 7,

    /// <summary>Flags that allow binding the same tuple several times.</summary>
    MultiBindFlagMask = MostRecentFlag | LoadBalancedFlag,
}

/// <summary>Conversions on <see cref="BitFlags"/>.</summary>
public static class BitFlagsExtensions
{
    /// <summary>Converts the bit set back to <see cref="Flags"/>.</summary>
    public static Flags ToFlags(this BitFlags f) => new()
    {
        MostRecent = (f & BitFlags.MostRecentFlag) != 0,
        LoadBalanced = (f & BitFlags.LoadBalancedFlag) != 0,
        TupleOnly = (f & BitFlags.TupleOnlyFlag) != 0,
    };
}

/// <summary>Reference counts per flag combination (ports.FlagCounter). A value type, as in Go.</summary>
public struct FlagCounter
{
    /// <summary>The number of flag combinations (Go nextFlag).</summary>
    internal const int NextFlag = 8;

    private Refs _refs;

    [InlineArray(NextFlag)]
    private struct Refs
    {
        private long _e0;
    }

    /// <summary>Adds a reference for flags. Throws on bits outside FlagMask, as Go panics.</summary>
    public void AddRef(BitFlags flags) => _refs[(int)flags]++;

    /// <summary>Drops a reference for flags.</summary>
    public void DropRef(BitFlags flags) => _refs[(int)flags]--;

    /// <summary>The total number of references.</summary>
    public readonly long TotalRefs()
    {
        long total = 0;
        foreach (long r in _refs)
        {
            total += r;
        }
        return total;
    }

    /// <summary>The number of references whose flags include all of flags.</summary>
    public readonly long FlagRefs(BitFlags flags)
    {
        long total = 0;
        for (int i = 0; i < NextFlag; i++)
        {
            if (((BitFlags)i & flags) == flags)
            {
                total += _refs[i];
            }
        }
        return total;
    }

    /// <summary>Reports whether every reference has all of flags.</summary>
    public readonly bool AllRefsHave(BitFlags flags)
    {
        for (int i = 0; i < NextFlag; i++)
        {
            if (((BitFlags)i & flags) != flags && _refs[i] > 0)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>The flags shared by every reference.</summary>
    public readonly BitFlags SharedFlags()
    {
        BitFlags intersection = BitFlags.FlagMask;
        for (int i = 0; i < NextFlag; i++)
        {
            if (_refs[i] > 0)
            {
                intersection &= (BitFlags)i;
            }
        }
        return intersection;
    }
}

/// <summary>A port reservation (ports.Reservation).</summary>
public struct Reservation
{
    /// <summary>The network protocols the port is reserved for.</summary>
    public NetworkProtocolNumber[]? Networks;

    /// <summary>The transport protocol.</summary>
    public TransportProtocolNumber Transport;

    /// <summary>The local address; the zero address means any.</summary>
    public Address Addr;

    /// <summary>The port; zero picks an ephemeral port.</summary>
    public ushort Port;

    /// <summary>The reuse flags.</summary>
    public Flags Flags;

    /// <summary>The bound device; zero means none.</summary>
    public NICID BindToDevice;

    /// <summary>The destination; only Addr and Port matter.</summary>
    public FullAddress Dest;

    internal readonly Destination Dst() => new(Dest.Addr, Dest.Port);
}

/// <summary>Tests a candidate port (ports.PortTester). Returns null and sets good, or an error.</summary>
public delegate Error? PortTester(ushort port, out bool good);

internal readonly record struct PortDescriptor(NetworkProtocolNumber Network, TransportProtocolNumber Transport, ushort Port);

internal readonly record struct Destination(Address Addr, ushort Port);

/// <summary>Allocates transport ports (ports.PortManager).</summary>
public sealed class PortManager
{
    private const ushort DefaultFirstEphemeral = 16000;

    private readonly ReaderWriterLockSlim _mu = new();
    private readonly Dictionary<PortDescriptor, Dictionary<Address, Dictionary<NICID, Dictionary<Destination, FlagCounter>>>> _allocatedPorts = [];
    private readonly ReaderWriterLockSlim _ephemeralMu = new();
    private ushort _firstEphemeral = DefaultFirstEphemeral;
    private ushort _numEphemeral = ushort.MaxValue - DefaultFirstEphemeral + 1;

    /// <summary>Creates a port manager with the default ephemeral range (NewPortManager).</summary>
    public static PortManager NewPortManager() => new();

    /// <summary>Picks a port in the ephemeral range that testPort accepts.</summary>
    public Error? PickEphemeralPort(Rand.RNG rng, PortTester testPort, out ushort port)
    {
        ushort first, count;
        _ephemeralMu.EnterReadLock();
        try
        {
            first = _firstEphemeral;
            count = _numEphemeral;
        }
        finally
        {
            _ephemeralMu.ExitReadLock();
        }
        return PickEphemeralPort(rng.Uint32(), first, count, testPort, out port);
    }

    internal static Error? PickEphemeralPort(uint offset, ushort first, ushort count, PortTester testPort, out ushort port)
    {
        for (uint i = 0; i < count; i++)
        {
            port = (ushort)(first + (offset + i) % count);
            Error? err = testPort(port, out bool ok);
            if (err is not null)
            {
                port = 0;
                return err;
            }
            if (ok)
            {
                return null;
            }
        }
        port = 0;
        return ErrNoPortAvailable.Instance;
    }

    /// <summary>
    /// Reserves res.Port, or an ephemeral port when it is zero. testPort, if
    /// set, gets the final say on each candidate.
    /// </summary>
    public Error? ReservePort(Rand.RNG rng, Reservation res, PortTester? testPort, out ushort reservedPort)
    {
        _mu.EnterWriteLock();
        try
        {
            if (res.Port != 0)
            {
                reservedPort = 0;
                if (!ReserveSpecificPortLocked(res, portSpecified: true))
                {
                    return ErrPortInUse.Instance;
                }
                if (testPort is not null)
                {
                    Error? err = testPort(res.Port, out bool ok);
                    if (err is not null)
                    {
                        ReleasePortLocked(res);
                        return err;
                    }
                    if (!ok)
                    {
                        ReleasePortLocked(res);
                        return ErrPortInUse.Instance;
                    }
                }
                reservedPort = res.Port;
                return null;
            }

            return PickEphemeralPort(rng, (ushort p, out bool good) =>
            {
                good = false;
                res.Port = p;
                if (!ReserveSpecificPortLocked(res, portSpecified: false))
                {
                    return null;
                }
                if (testPort is not null)
                {
                    Error? err = testPort(p, out bool ok);
                    if (err is not null)
                    {
                        ReleasePortLocked(res);
                        return err;
                    }
                    if (!ok)
                    {
                        ReleasePortLocked(res);
                        return null;
                    }
                }
                good = true;
                return null;
            }, out reservedPort);
        }
        finally
        {
            _mu.ExitWriteLock();
        }
    }

    private bool ReserveSpecificPortLocked(Reservation res, bool portSpecified)
    {
        NetworkProtocolNumber[] networks = res.Networks ?? [];
        foreach (NetworkProtocolNumber network in networks)
        {
            var desc = new PortDescriptor(network, res.Transport, res.Port);
            if (_allocatedPorts.TryGetValue(desc, out var addrs) && !AddrIsAvailable(addrs, res, portSpecified))
            {
                return false;
            }
        }

        BitFlags flagBits = res.Flags.Bits();
        Destination dst = res.Dst();
        foreach (NetworkProtocolNumber network in networks)
        {
            CounterFor(new PortDescriptor(network, res.Transport, res.Port), res, dst).AddRef(flagBits);
        }
        return true;
    }

    /// <summary>Returns the counter for dst, creating every level of the map on the way.</summary>
    private ref FlagCounter CounterFor(PortDescriptor desc, in Reservation res, Destination dst)
    {
        ref var addrToDev = ref CollectionsMarshal.GetValueRefOrAddDefault(_allocatedPorts, desc, out _);
        addrToDev ??= [];
        ref var devToDest = ref CollectionsMarshal.GetValueRefOrAddDefault(addrToDev, res.Addr, out _);
        devToDest ??= [];
        ref var destToCntr = ref CollectionsMarshal.GetValueRefOrAddDefault(devToDest, res.BindToDevice, out _);
        destToCntr ??= [];
        return ref CollectionsMarshal.GetValueRefOrAddDefault(destToCntr, dst, out _);
    }

    /// <summary>Reserves a full 5-tuple. Returns false if it conflicts with an existing reservation.</summary>
    public bool ReserveTuple(Reservation res)
    {
        BitFlags flagBits = res.Flags.Bits();
        Destination dst = res.Dst();
        _mu.EnterWriteLock();
        try
        {
            bool undo = false;
            foreach (NetworkProtocolNumber network in res.Networks ?? [])
            {
                ref FlagCounter counter = ref CounterFor(new PortDescriptor(network, res.Transport, res.Port), res, dst);
                if (counter.TotalRefs() != 0 && (counter.SharedFlags() & flagBits) == 0)
                {
                    undo = true;
                }
                counter.AddRef(flagBits);
            }
            if (undo)
            {
                ReleasePortLocked(res);
                return false;
            }
            return true;
        }
        finally
        {
            _mu.ExitWriteLock();
        }
    }

    /// <summary>Releases a reservation.</summary>
    public void ReleasePort(Reservation res)
    {
        _mu.EnterWriteLock();
        try
        {
            ReleasePortLocked(res);
        }
        finally
        {
            _mu.ExitWriteLock();
        }
    }

    private void ReleasePortLocked(Reservation res)
    {
        Destination dst = res.Dst();
        foreach (NetworkProtocolNumber network in res.Networks ?? [])
        {
            var desc = new PortDescriptor(network, res.Transport, res.Port);
            if (!_allocatedPorts.TryGetValue(desc, out var addrToDev)
                || !addrToDev.TryGetValue(res.Addr, out var devToDest)
                || !devToDest.TryGetValue(res.BindToDevice, out var destToCounter))
            {
                continue;
            }
            if (!destToCounter.TryGetValue(dst, out FlagCounter counter))
            {
                continue;
            }
            counter.DropRef(res.Flags.Bits());
            if (counter.TotalRefs() > 0)
            {
                destToCounter[dst] = counter;
                continue;
            }
            destToCounter.Remove(dst);
            if (destToCounter.Count > 0)
            {
                continue;
            }
            devToDest.Remove(res.BindToDevice);
            if (devToDest.Count > 0)
            {
                continue;
            }
            addrToDev.Remove(res.Addr);
            if (addrToDev.Count > 0)
            {
                continue;
            }
            _allocatedPorts.Remove(desc);
        }
    }

    /// <summary>The first and last ephemeral ports.</summary>
    public (ushort First, ushort Last) PortRange()
    {
        _ephemeralMu.EnterReadLock();
        try
        {
            return (_firstEphemeral, (ushort)(_firstEphemeral + _numEphemeral - 1));
        }
        finally
        {
            _ephemeralMu.ExitReadLock();
        }
    }

    /// <summary>Sets the ephemeral range. Fails with ErrInvalidPortRange when start exceeds end.</summary>
    public Error? SetPortRange(ushort start, ushort end)
    {
        if (start > end)
        {
            return ErrInvalidPortRange.Instance;
        }
        _ephemeralMu.EnterWriteLock();
        try
        {
            _firstEphemeral = start;
            _numEphemeral = (ushort)(end - start + 1);
        }
        finally
        {
            _ephemeralMu.ExitWriteLock();
        }
        return null;
    }

    private static readonly Address AnyIPAddress = default;

    private static (BitFlags Flags, long Count) IntersectionFlags(Dictionary<Destination, FlagCounter> dc, in Reservation res)
    {
        BitFlags intersection = BitFlags.FlagMask;
        long count = 0;
        Destination dst = res.Dst();
        foreach ((Destination dest, FlagCounter counter) in dc)
        {
            if (dest == dst)
            {
                intersection &= counter.SharedFlags();
                count++;
                continue;
            }
            if (dest.Addr == AnyIPAddress || res.Dest.Addr == AnyIPAddress)
            {
                intersection &= ~BitFlags.TupleOnlyFlag | counter.SharedFlags();
                count++;
            }
        }
        return (intersection, count);
    }

    private static bool DeviceIsAvailable(Dictionary<NICID, Dictionary<Destination, FlagCounter>> dd, in Reservation res, bool portSpecified)
    {
        BitFlags flagBits = res.Flags.Bits();
        BitFlags intersection;
        if (res.BindToDevice == 0)
        {
            if (!portSpecified)
            {
                return false;
            }
            intersection = BitFlags.FlagMask;
            foreach (var dest in dd.Values)
            {
                (BitFlags flags, long count) = IntersectionFlags(dest, res);
                if (count == 0)
                {
                    continue;
                }
                intersection &= flags;
                if ((intersection & flagBits) == 0)
                {
                    return false;
                }
            }
            return true;
        }

        intersection = BitFlags.FlagMask;
        if (dd.TryGetValue(0, out var anyDests))
        {
            (intersection, long count) = IntersectionFlags(anyDests, res);
            if (count > 0)
            {
                if ((intersection & flagBits) == 0)
                {
                    return false;
                }
                if (!portSpecified)
                {
                    return false;
                }
            }
        }

        if (dd.TryGetValue(res.BindToDevice, out var dests))
        {
            (BitFlags flags, long count) = IntersectionFlags(dests, res);
            intersection &= flags;
            if (count > 0)
            {
                if ((intersection & flagBits) == 0)
                {
                    return false;
                }
                if (!portSpecified)
                {
                    return false;
                }
            }
        }
        return true;
    }

    private static bool AddrIsAvailable(Dictionary<Address, Dictionary<NICID, Dictionary<Destination, FlagCounter>>> ad, in Reservation res, bool portSpecified)
    {
        if (res.Addr == AnyIPAddress)
        {
            foreach (var devices in ad.Values)
            {
                if (!DeviceIsAvailable(devices, res, portSpecified))
                {
                    return false;
                }
            }
            return true;
        }
        if (ad.TryGetValue(AnyIPAddress, out var anyDevices) && !DeviceIsAvailable(anyDevices, res, portSpecified))
        {
            return false;
        }
        if (ad.TryGetValue(res.Addr, out var addrDevices) && !DeviceIsAvailable(addrDevices, res, portSpecified))
        {
            return false;
        }
        return true;
    }
}
