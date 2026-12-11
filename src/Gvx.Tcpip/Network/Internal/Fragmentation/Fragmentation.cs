// Port of pkg/tcpip/network/internal/fragmentation/fragmentation.go,
// reassembler.go, the reassemblerList of reassembler_list.go, and
// nat_reassembly_xplat.go (ProcessOnIngress).

using Gvx.Errors;
using Gvx.Ilist;
using Gvx.Tcpip.Stack;
using Gvx.Time;

namespace Gvx.Tcpip.Network.Internal.Fragmentation;

/// <summary>Identifies the fragments of one packet (fragmentation.FragmentID).</summary>
public readonly record struct FragmentID(Address Source, Address Destination, uint ID, byte Protocol);

/// <summary>Handles reassembly timeouts (fragmentation.TimeoutHandler).</summary>
public interface ITimeoutHandler
{
    /// <summary>Called with the first fragment, or null, when reassembly times out.</summary>
    void OnReassemblyTimeout(PacketBuffer? pkt);
}

internal struct ReassemblerLinker : ILinker<Reassembler>
{
    public static ref Entry<Reassembler> Links(Reassembler elem) => ref elem.Links;
}

/// <summary>A range of a packet being reassembled (fragmentation.hole).</summary>
internal struct Hole
{
    internal ushort First;
    internal ushort Last;
    internal bool Filled;
    internal bool Final;

    // The fragment that fills the hole.
    internal PacketBuffer? Pkt;
}

/// <summary>Reassembles the fragments of one packet (fragmentation.reassembler).</summary>
internal sealed class Reassembler
{
    internal Entry<Reassembler> Links;
    internal readonly FragmentID Id;
    internal int MemSize;
    internal byte _proto;
    // Holes[..HoleCount] are the holes. Go keeps a slice; an array and a
    // count avoid the List object.
    internal Hole[]? Holes;
    internal int HoleCount;
    internal int _filled;
    internal bool _done;
    internal readonly MonotonicTime CreatedAt;

    // The first fragment, kept for the reassembly timeout handler.
    internal PacketBuffer? Pkt;

    internal Reassembler(FragmentID id, IClock clock)
    {
        Id = id;
        CreatedAt = clock.NowMonotonic();
        // Two fragments need three holes; four avoids a regrowth.
        Holes = new Hole[4];
        Holes[0] = new Hole { First = 0, Last = ushort.MaxValue, Filled = false, Final = true };
        HoleCount = 1;
    }

    internal GoError? Process(ushort first, ushort last, bool more, byte proto, PacketBuffer pkt, out PacketBuffer? resPkt, out byte resProto, out bool done, out int memConsumed)
    {
        resPkt = null;
        resProto = 0;
        done = false;
        memConsumed = 0;
        // Go guards each reassembler with its own mutex; locking the
        // reassembler itself saves that allocation.
        lock (this)
        {
            if (_done)
            {
                // A concurrent goroutine might have already reassembled the
                // packet and emptied the heap while this one was waiting.
                return null;
            }
            bool holeFound = false;
            for (int i = 0; i < HoleCount; i++)
            {
                Hole currentHole = Holes![i];
                if (last < currentHole.First || currentHole.Last < first)
                {
                    continue;
                }
                // For IPv6, overlaps with an existing fragment are explicitly
                // forbidden by RFC 8200; for IPv4 they are not, but Linux drops
                // them anyway.
                if (first < currentHole.First || currentHole.Last < last)
                {
                    return Fragmentation.ErrFragmentOverlap;
                }
                if (!more && (!currentHole.Final || (currentHole.Filled && currentHole.Last != last)))
                {
                    return Fragmentation.ErrFragmentConflict;
                }
                holeFound = true;
                if (currentHole.Filled)
                {
                    // Accept duplicate fragments, as Linux does.
                    if (first != currentHole.First || last != currentHole.Last)
                    {
                        return Fragmentation.ErrFragmentOverlap;
                    }
                    continue;
                }
                if (first > currentHole.First)
                {
                    AddHole(new Hole { First = currentHole.First, Last = (ushort)(first - 1), Filled = false, Final = false });
                }
                if (last < currentHole.Last && more)
                {
                    AddHole(new Hole { First = (ushort)(last + 1), Last = currentHole.Last, Filled = false, Final = currentHole.Final });
                    currentHole.Final = false;
                }
                memConsumed = pkt.MemSize();
                MemSize += memConsumed;
                Holes![i] = new Hole { First = first, Last = last, Filled = true, Final = currentHole.Final, Pkt = pkt.Clone() };
                _filled++;
                // For IPv6 the first fragment carries the upper layer header;
                // keep it for the timeout handler.
                if (first == 0)
                {
                    Pkt?.DecRef();
                    Pkt = pkt.Clone();
                    _proto = proto;
                }
                break;
            }
            if (!holeFound)
            {
                // The fragment lies beyond the final fragment.
                return Fragmentation.ErrFragmentConflict;
            }
            if (_filled < HoleCount)
            {
                return null;
            }
            // Go's slices.SortFunc is not stable, but hole starts are distinct.
            Span<Hole> holes = Holes.AsSpan(0, HoleCount);
            holes.Sort(static (a, b) => a.First.CompareTo(b.First));
            resPkt = holes[0].Pkt!.Clone();
            for (int i = 1; i < holes.Length; i++)
            {
                Gvx.Tcpip.Stack.Stack.MergeFragment(resPkt, holes[i].Pkt!);
            }
            resProto = _proto;
            done = true;
            return null;
        }
    }

    private void AddHole(Hole h)
    {
        if (HoleCount == Holes!.Length)
        {
            Array.Resize(ref Holes, HoleCount * 2);
        }
        Holes[HoleCount++] = h;
    }

    internal bool CheckDoneOrMark()
    {
        // Go guards each reassembler with its own mutex; locking the
        // reassembler itself saves that allocation.
        lock (this)
        {
            bool prev = _done;
            _done = true;
            return prev;
        }
    }
}

/// <summary>Reassembles IP fragments with memory limits and timeouts (fragmentation.Fragmentation).</summary>
public sealed class Fragmentation
{
    /// <summary>The memory use above which reassemblers are evicted (4 MiB).</summary>
    public const int HighFragThreshold = 4 << 20;

    /// <summary>The memory use eviction brings the total down to (3 MiB).</summary>
    public const int LowFragThreshold = 3 << 20;

    private const ushort MinBlockSize = 1;

    public static readonly GoError ErrInvalidArgs = new("invalid args");
    public static readonly GoError ErrFragmentOverlap = new("overlapping fragments");
    public static readonly GoError ErrFragmentConflict = new("conflicting fragments");

    internal readonly Lock _mu = new();
    internal readonly int _highLimit;
    internal readonly int _lowLimit;
    internal Dictionary<FragmentID, Reassembler>? _reassemblers = [];
    internal List<Reassembler, ReassemblerLinker> _rList;
    internal int _memSize;
    internal readonly Duration _timeout;
    internal readonly ushort _blockSize;
    internal readonly IClock _clock;
    internal readonly Job _releaseJob;
    internal readonly ITimeoutHandler? _timeoutHandler;

    private Fragmentation(ushort blockSize, int highMemoryLimit, int lowMemoryLimit, Duration reassemblingTimeout, IClock clock, ITimeoutHandler? timeoutHandler)
    {
        _highLimit = highMemoryLimit;
        _lowLimit = lowMemoryLimit;
        _timeout = reassemblingTimeout;
        _blockSize = blockSize;
        _clock = clock;
        _timeoutHandler = timeoutHandler;
        _releaseJob = Job.NewJob(clock, _mu, ReleaseReassemblersLocked);
    }

    /// <summary>
    /// Creates a reassembler set (NewFragmentation). Fragment offsets and the
    /// sizes of non-final fragments must be multiples of blockSize.
    /// </summary>
    public static Fragmentation NewFragmentation(ushort blockSize, int highMemoryLimit, int lowMemoryLimit, Duration reassemblingTimeout, IClock clock, ITimeoutHandler? timeoutHandler)
    {
        if (lowMemoryLimit >= highMemoryLimit)
        {
            lowMemoryLimit = highMemoryLimit;
        }
        if (lowMemoryLimit < 0)
        {
            lowMemoryLimit = 0;
        }
        if (blockSize < MinBlockSize)
        {
            blockSize = MinBlockSize;
        }
        return new Fragmentation(blockSize, highMemoryLimit, lowMemoryLimit, reassemblingTimeout, clock, timeoutHandler);
    }

    /// <summary>
    /// Adds a fragment like Process, but gives each private NAT pipe epoch its
    /// own reassembler (ProcessOnIngress). Packets on other links use this one.
    /// </summary>
    public GoError? ProcessOnIngress(FragmentID id, ushort first, ushort last, bool more, byte proto, PacketBuffer pkt, out PacketBuffer? resPkt, out byte firstFragmentProto, out bool done)
    {
        if (pkt.NATInput() is not { } input)
        {
            return Process(id, first, last, more, proto, pkt, out resPkt, out firstFragmentProto, out done);
        }
        return ProcessNAT(input, id, first, last, more, proto, pkt, out resPkt, out firstFragmentProto, out done);
    }

    // The NAT path of ProcessOnIngress; separate so that its closures are not
    // allocated on the ordinary path.
    private GoError? ProcessNAT(NATPacketInput input, FragmentID id, ushort first, ushort last, bool more, byte proto, PacketBuffer pkt, out PacketBuffer? resPkt, out byte firstFragmentProto, out bool done) =>
        NATPacketInput.ReassembleNAT(input, pkt.NetworkProtocolNumber, () =>
        {
            ITimeoutHandler? timeout = null;
            if (_timeoutHandler is not null)
            {
                timeout = new GuardedTimeoutHandler(input.GuardReassemblyTimeout(_timeoutHandler.OnReassemblyTimeout));
            }
            return new NatFragmentation(NewFragmentation(_blockSize, _highLimit, _lowLimit, _timeout, _clock, timeout));
        }, (NatFragmentation n, out PacketBuffer? r, out byte p, out bool d) => n.F.Process(id, first, last, more, proto, pkt, out r, out p, out d),
        out resPkt, out firstFragmentProto, out done);

    // A reassembler of one NAT pipe epoch (natFragmentation). Release also
    // cancels the release job.
    private sealed class NatFragmentation(Fragmentation f) : INATReassembler
    {
        internal readonly Fragmentation F = f;

        public void Release()
        {
            F.Release();
            lock (F._mu)
            {
                F._releaseJob.Cancel();
            }
        }
    }

    private sealed class GuardedTimeoutHandler(Action<PacketBuffer?> h) : ITimeoutHandler
    {
        public void OnReassemblyTimeout(PacketBuffer? pkt) => h(pkt);
    }

    /// <summary>
    /// Adds the fragment [first, last] of packet id (Process). done is true and
    /// resPkt holds the packet when the last missing fragment arrives.
    /// </summary>
    public GoError? Process(FragmentID id, ushort first, ushort last, bool more, byte proto, PacketBuffer pkt, out PacketBuffer? resPkt, out byte firstFragmentProto, out bool done)
    {
        resPkt = null;
        firstFragmentProto = 0;
        done = false;
        if (first > last)
        {
            return new GoError($"first={first} is greater than last={last}: {ErrInvalidArgs.Message}", ErrInvalidArgs);
        }
        if (first % _blockSize != 0)
        {
            return new GoError($"first={first} is not a multiple of block size={_blockSize}: {ErrInvalidArgs.Message}", ErrInvalidArgs);
        }
        ushort fragmentSize = (ushort)(last - first + 1);
        if (more && fragmentSize % _blockSize != 0)
        {
            return new GoError($"fragment size={fragmentSize} bytes is not a multiple of block size={_blockSize} on non-final fragment: {ErrInvalidArgs.Message}", ErrInvalidArgs);
        }
        if (pkt.Data().Size() is int l && l != fragmentSize)
        {
            return new GoError($"got fragment size={l} bytes not equal to the expected fragment size={fragmentSize} bytes (first={first} last={last}): {ErrInvalidArgs.Message}", ErrInvalidArgs);
        }

        Reassembler? r;
        lock (_mu)
        {
            if (_reassemblers is null)
            {
                return new GoError("Release() called before fragmentation processing could finish");
            }
            if (!_reassemblers.TryGetValue(id, out r))
            {
                r = new Reassembler(id, _clock);
                _reassemblers[id] = r;
                bool wasEmpty = _rList.Empty();
                _rList.PushFront(r);
                if (wasEmpty)
                {
                    // The list was empty, so no release job runs; start one.
                    ReleaseReassemblersLocked();
                }
            }
        }

        GoError? err = r.Process(first, last, more, proto, pkt, out resPkt, out firstFragmentProto, out done, out int memConsumed);
        if (err is not null)
        {
            // The reassembler cannot finish; drop it.
            lock (_mu)
            {
                Release(r, timedOut: false);
            }
            resPkt = null;
            firstFragmentProto = 0;
            done = false;
            return new GoError($"fragmentation processing error: {err.Message}", err);
        }
        lock (_mu)
        {
            _memSize += memConsumed;
            if (done)
            {
                Release(r, timedOut: false);
            }
            // Evict the oldest reassemblers above the high limit.
            if (_memSize > _highLimit)
            {
                while (_memSize > _lowLimit)
                {
                    Reassembler? tail = _rList.Back();
                    if (tail is null)
                    {
                        break;
                    }
                    Release(tail, timedOut: false);
                }
            }
        }
        return null;
    }

    /// <summary>Releases every reassembler; later Process calls fail (Release).</summary>
    public void Release()
    {
        lock (_mu)
        {
            if (_reassemblers is null)
            {
                return;
            }
            foreach (Reassembler r in _reassemblers.Values.ToArray())
            {
                Release(r, timedOut: false);
            }
            _reassemblers = null;
        }
    }

    private void Release(Reassembler r, bool timedOut)
    {
        // Before releasing a fragment, check whether it is already done.
        if (r.CheckDoneOrMark())
        {
            return;
        }
        _reassemblers?.Remove(r.Id);
        _rList.Remove(r);
        _memSize -= r.MemSize;
        if (_memSize < 0)
        {
            Gvx.Log.Warningf($"memory counter < 0 ({_memSize}), this is an accounting bug that requires investigation");
            _memSize = 0;
        }
        if (timedOut && _timeoutHandler is { } h)
        {
            h.OnReassemblyTimeout(r.Pkt);
        }
        if (r.Pkt is not null)
        {
            r.Pkt.DecRef();
            r.Pkt = null;
        }
        if (r.Holes is { } holes)
        {
            foreach (Hole hole in holes.AsSpan(0, r.HoleCount))
            {
                hole.Pkt?.DecRef();
            }
        }
        r.Holes = null;
    }

    // Releases timed out reassemblers from the back of the list and schedules
    // the next check (releaseReassemblersLocked).
    private void ReleaseReassemblersLocked()
    {
        MonotonicTime now = _clock.NowMonotonic();
        while (_rList.Back() is { } r)
        {
            Duration elapsed = now.Sub(r.CreatedAt);
            if (_timeout > elapsed)
            {
                // Go schedules another timer even when one is pending. A
                // pending job that fires no later finds the same reassembler
                // and reschedules for it, so skipping is equivalent and saves
                // a timer per reassembly.
                if (!_releaseJob.PendingBy(now.Add(_timeout - elapsed)))
                {
                    _releaseJob.Schedule(_timeout - elapsed);
                }
                break;
            }
            Release(r, timedOut: true);
        }
    }
}

/// <summary>Splits a packet into fragments (fragmentation.PacketFragmenter).</summary>
public struct PacketFragmenter
{
    internal Gvx.Buffer _data;
    internal readonly int _reserve;
    internal readonly int _fragmentPayloadLen;
    internal readonly int _fragmentCount;
    internal int _currentFragment;
    internal int _fragmentOffset;
    internal readonly uint _mark;

    private PacketFragmenter(Gvx.Buffer data, int reserve, int fragmentPayloadLen, int fragmentCount, uint mark)
    {
        _data = data;
        _reserve = reserve;
        _fragmentPayloadLen = fragmentPayloadLen;
        _fragmentCount = fragmentCount;
        _mark = mark;
    }

    /// <summary>
    /// Prepares to fragment the transport header and data of pkt into pieces
    /// of fragmentPayloadLen bytes, each with reserve header bytes (MakePacketFragmenter).
    /// </summary>
    public static PacketFragmenter MakePacketFragmenter(PacketBuffer pkt, uint fragmentPayloadLen, int reserve)
    {
        // The data is split into payloads of up to fragmentPayloadLen bytes; the
        // transport header is part of the first fragment's payload.
        Gvx.Buffer fragmentableData = default;
        fragmentableData.Append(pkt.TransportHeader().View());
        Gvx.Buffer pktBuf = pkt.Data().ToBuffer();
        fragmentableData.Merge(ref pktBuf);
        uint fragmentCount = ((uint)fragmentableData.Size + fragmentPayloadLen - 1) / fragmentPayloadLen;
        return new PacketFragmenter(fragmentableData, reserve, (int)fragmentPayloadLen, (int)fragmentCount, pkt.Mark);
    }

    /// <summary>The next fragment with its payload offset, length, and whether more follow (BuildNextFragment).</summary>
    public PacketBuffer BuildNextFragment(out int offset, out int copied, out bool more)
    {
        if (_currentFragment >= _fragmentCount)
        {
            throw new InvalidOperationException("BuildNextFragment should not be called again after the last fragment was returned");
        }
        PacketBuffer fragPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = _reserve, Mark = _mark });
        copied = fragPkt.Data().ReadFrom(ref _data, _fragmentPayloadLen);
        offset = _fragmentOffset;
        _fragmentOffset += copied;
        _currentFragment++;
        more = _currentFragment != _fragmentCount;
        return fragPkt;
    }

    /// <summary>The fragments not built yet (RemainingFragmentCount).</summary>
    public readonly int RemainingFragmentCount() => _fragmentCount - _currentFragment;

    /// <summary>Frees the remaining data (Release).</summary>
    public void Release() => _data.Release();
}
