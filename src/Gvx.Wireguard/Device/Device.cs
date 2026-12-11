// Port of golang.zx2c4.com/wireguard/device/device.go, constants.go,
// queueconstants_default.go, logger.go, tun.go, ip.go, and pools.go.
//
// Goroutines become dedicated background threads. Go's channels are GoChan
// values; the WaitGroups that close the shared queues are WorkQueue
// counters. time.Now, timers, and crypto/rand go through the IClock and
// IRandom given in DeviceOptions.

using System.Runtime.CompilerServices;
using Gvx.Wireguard.Conn;
using Gvx.Wireguard.Tun;

namespace Gvx.Wireguard;

/// <summary>The device logger (Logger). A null delegate discards that level.</summary>
public sealed class Logger
{
    /// <summary>Verbose messages; null discards them.</summary>
    public Action<string>? Verbosef { get; init; }

    /// <summary>Error messages; null discards them.</summary>
    public Action<string>? Errorf { get; init; }

    /// <summary>Reports whether verbose messages are wanted; null means always when Verbosef is set.</summary>
    public Func<bool>? VerboseEnabled { get; init; }

    /// <summary>A logger that discards everything (DiscardLogf at both levels).</summary>
    public static readonly Logger Discard = new();
}

/// <summary>Test seams for a device: time, randomness, and the worker count.</summary>
public sealed class DeviceOptions
{
    /// <summary>The clock; SystemClock by default.</summary>
    public IClock Clock { get; init; } = SystemClock.Instance;

    /// <summary>The random source for ephemeral keys, indexes, and cookies.</summary>
    public IRandom Random { get; init; } = SystemRandom.Instance;

    /// <summary>The number of encryption, decryption, and handshake workers (runtime.NumCPU).</summary>
    public int Workers { get; init; } = Environment.ProcessorCount;
}

internal sealed class OutboundElement
{
    public byte[] Buffer = null!;
    public int PacketOff;
    public int PacketLen;
    public ulong Nonce;
    public Keypair? Keypair;
    public Peer? Peer;

    public void ClearPointers()
    {
        Buffer = null!;
        PacketOff = 0;
        PacketLen = 0;
        Keypair?.Release();
        Keypair = null;
        Peer = null;
    }
}

internal sealed class OutboundContainer
{
    public readonly DoneGate Gate = new();
    public readonly List<OutboundElement> Elems;

    public OutboundContainer(int batch) => Elems = new List<OutboundElement>(batch);
}

internal sealed class InboundElement
{
    public byte[] Buffer = null!;
    public int PacketOff;

    // -1 is a nil packet (a failed decryption).
    public int PacketLen;
    public ulong Counter;
    public Keypair? Keypair;
    public IEndpoint? Endpoint;

    public void ClearPointers()
    {
        Buffer = null!;
        PacketOff = 0;
        PacketLen = 0;
        Keypair?.Release();
        Keypair = null;
        Endpoint = null;
    }
}

internal sealed class InboundContainer
{
    public readonly DoneGate Gate = new();
    public readonly List<InboundElement> Elems;

    public InboundContainer(int batch) => Elems = new List<InboundElement>(batch);
}

internal struct HandshakeElement
{
    public uint MsgType;
    public byte[] Buffer;
    public int PacketLen;
    public IEndpoint? Endpoint;
}

/// <summary>A WireGuard device (Device).</summary>
public sealed partial class Device
{
    /// <summary>RekeyAfterMessages.</summary>
    public const ulong RekeyAfterMessages = 1UL << 60;

    /// <summary>RejectAfterMessages.</summary>
    public const ulong RejectAfterMessages = ulong.MaxValue - (1UL << 13);

    /// <summary>RekeyAfterTime.</summary>
    public const long RekeyAfterTime = 120 * Second;

    /// <summary>RekeyAttemptTime.</summary>
    public const long RekeyAttemptTime = 90 * Second;

    /// <summary>RekeyTimeout.</summary>
    public const long RekeyTimeout = 5 * Second;

    /// <summary>MaxTimerHandshakes.</summary>
    public const uint MaxTimerHandshakes = 90 / 5;

    /// <summary>RekeyTimeoutJitterMaxMs.</summary>
    public const uint RekeyTimeoutJitterMaxMs = 334;

    /// <summary>RejectAfterTime.</summary>
    public const long RejectAfterTime = 180 * Second;

    /// <summary>KeepaliveTimeout.</summary>
    public const long KeepaliveTimeout = 10 * Second;

    /// <summary>CookieRefreshTime.</summary>
    public const long CookieRefreshTime = 120 * Second;

    /// <summary>HandshakeInitationRate.</summary>
    public const long HandshakeInitationRate = Second / 50;

    /// <summary>PaddingMultiple.</summary>
    public const int PaddingMultiple = 16;

    /// <summary>MaxSegmentSize.</summary>
    public const int MaxSegmentSize = (1 << 16) - 1;

    /// <summary>MinMessageSize.</summary>
    public const int MinMessageSize = Noise.MessageKeepaliveSize;

    /// <summary>MaxMessageSize.</summary>
    public const int MaxMessageSize = MaxSegmentSize;

    /// <summary>MaxContentSize.</summary>
    public const int MaxContentSize = MaxSegmentSize - Noise.MessageTransportSize;

    /// <summary>UnderLoadAfterTime.</summary>
    public const long UnderLoadAfterTime = Second;

    /// <summary>MaxPeers.</summary>
    public const int MaxPeers = 1 << 16;

    /// <summary>QueueStagedSize.</summary>
    public const int QueueStagedSize = Conn.Conn.IdealBatchSize;

    /// <summary>QueueOutboundSize.</summary>
    public const int QueueOutboundSize = 1024;

    /// <summary>QueueInboundSize.</summary>
    public const int QueueInboundSize = 1024;

    /// <summary>QueueHandshakeSize.</summary>
    public const int QueueHandshakeSize = 1024;

    /// <summary>DefaultMTU.</summary>
    public const int DefaultMTU = 1420;

    private const long Second = 1_000_000_000;

    private const uint StateDown = 0;
    private const uint StateUp = 1;
    private const uint StateClosed = 2;

    private int _state = (int)StateDown;
    private readonly WaitGroup _stateStopping = new();
    private readonly Lock _stateMu = new();

    private readonly WaitGroup _netStopping = new();
    internal Gvx.Sync.RWMutex NetMu;
    internal IBind? NetBind;
    private ushort _netPort;
    private uint _netFwmark;
    internal bool BrokenRoaming;

    private Gvx.Sync.RWMutex _staticIdentity;
    private NoisePrivateKey _staticPrivateKey;
    private NoisePublicKey _staticPublicKey;

    private Gvx.Sync.RWMutex _peersMu;
    private Dictionary<NoisePublicKey, Peer> _keyMap = [];

    private long _underLoadUntil;
    private readonly Ratelimiter _limiter = new();

    internal readonly AllowedIPs AllowedIps = new();
    private readonly IndexTable _indexTable;
    private readonly CookieChecker _cookieChecker = new();

    private readonly WaitPool<InboundContainer> _inboundContainers;
    private readonly WaitPool<OutboundContainer> _outboundContainers;
    private readonly WaitPool<byte[]> _messageBuffers;
    private readonly WaitPool<InboundElement> _inboundElements;
    private readonly WaitPool<OutboundElement> _outboundElements;

    internal readonly WorkQueue<OutboundContainer> EncryptionQueue;
    internal readonly WorkQueue<InboundContainer> DecryptionQueue;
    internal readonly WorkQueue<HandshakeElement> HandshakeQueue;

    internal readonly IDevice TunDevice;
    private int _mtu;

    internal Gvx.Sync.RWMutex IpcMutex;
    private readonly ManualResetEventSlim _closed = new();
    private readonly Logger _log;
    private readonly IClock _clock;
    private readonly IRandom _rand;

    /// <summary>Creates a device over a tun device and a bind, and starts its workers (NewDevice).</summary>
    public Device(IDevice tunDevice, IBind bind, Logger? logger, DeviceOptions? options = null)
    {
        options ??= new DeviceOptions();
        _clock = options.Clock;
        _rand = options.Random;
        _log = logger ?? Logger.Discard;
        NetBind = bind;
        TunDevice = tunDevice;
        _cookieChecker.Clock = _clock;
        _cookieChecker.Rand = _rand;
        Exception? err = TunDevice.MTU(out long mtu);
        if (err is not null)
        {
            LogError($"Trouble determining MTU, assuming default: {err.Message}");
            mtu = DefaultMTU;
        }
        _mtu = (int)mtu;
        _limiter.Init(_clock);
        _indexTable = new IndexTable(_rand);
        int batch = BatchSize();
        _inboundContainers = new WaitPool<InboundContainer>(() => new InboundContainer(batch));
        _outboundContainers = new WaitPool<OutboundContainer>(() => new OutboundContainer(batch));
        _messageBuffers = new WaitPool<byte[]>(static () => new byte[MaxMessageSize]);
        _inboundElements = new WaitPool<InboundElement>(static () => new InboundElement());
        _outboundElements = new WaitPool<OutboundElement>(static () => new OutboundElement());
        HandshakeQueue = new WorkQueue<HandshakeElement>(QueueHandshakeSize);
        EncryptionQueue = new WorkQueue<OutboundContainer>(QueueOutboundSize);
        DecryptionQueue = new WorkQueue<InboundContainer>(QueueInboundSize);

        int cpus = Math.Max(1, options.Workers);
        EncryptionQueue.Add(cpus);
        for (int i = 0; i < cpus; i++)
        {
            int id = i + 1;
            StartThread($"wg-encrypt-{id}", () => RoutineEncryption(id));
            StartThread($"wg-decrypt-{id}", () => RoutineDecryption(id));
            StartThread($"wg-handshake-{id}", () => RoutineHandshake(id));
        }
        _stateStopping.Add(1);
        EncryptionQueue.Add(1);
        StartThread("wg-tun-reader", RoutineReadFromTUN);
        StartThread("wg-tun-events", RoutineTUNEventReader);
    }

    internal static void StartThread(string name, Action body)
    {
        var t = new Thread(() => body()) { IsBackground = true, Name = name };
        t.Start();
    }

    internal IClock Clock => _clock;

    internal IndexTable IndexTableRef => _indexTable;

    internal int Mtu => Volatile.Read(ref _mtu);

    internal bool IsVerbose => _log.Verbosef is not null && (_log.VerboseEnabled?.Invoke() ?? true);

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void LogVerboseSlow(string s) => _log.Verbosef?.Invoke(s);

    internal void LogVerbose(string s)
    {
        if (IsVerbose)
        {
            _log.Verbosef!(s);
        }
    }

    internal void LogError(string s) => _log.Errorf?.Invoke(s);

    private uint DeviceState => (uint)Volatile.Read(ref _state);

    internal bool IsClosed => DeviceState == StateClosed;

    internal bool IsUp => DeviceState == StateUp;

    private static string StateName(uint s) => s switch
    {
        StateDown => "deviceStateDown",
        StateUp => "deviceStateUp",
        StateClosed => "deviceStateClosed",
        _ => $"deviceState({s})",
    };

    private void RemovePeerLocked(Peer peer, NoisePublicKey key)
    {
        AllowedIps.RemoveByPeer(peer);
        peer.Stop();
        _keyMap.Remove(key);
    }

    private Exception? ChangeState(uint want)
    {
        lock (_stateMu)
        {
            uint old = DeviceState;
            if (old == StateClosed)
            {
                LogVerbose($"Interface closed, ignored requested state {StateName(want)}");
                return null;
            }
            Exception? err = null;
            if (want == old)
            {
                return null;
            }
            if (want == StateUp)
            {
                Volatile.Write(ref _state, (int)StateUp);
                err = UpLocked();
                if (err is null)
                {
                    LogVerbose($"Interface state was {StateName(old)}, requested {StateName(want)}, now {StateName(DeviceState)}");
                    return null;
                }
            }
            Volatile.Write(ref _state, (int)StateDown);
            Exception? errDown = DownLocked();
            err ??= errDown;
            LogVerbose($"Interface state was {StateName(old)}, requested {StateName(want)}, now {StateName(DeviceState)}");
            return err;
        }
    }

    private Exception? UpLocked()
    {
        Exception? err = BindUpdate();
        if (err is not null)
        {
            LogError($"Unable to update bind: {err.Message}");
            return err;
        }
        IpcMutex.Lock();
        try
        {
            _peersMu.RLock();
            foreach (Peer peer in _keyMap.Values)
            {
                peer.Start();
                if (peer.PersistentKeepaliveInterval > 0)
                {
                    peer.SendKeepalive();
                }
            }
            _peersMu.RUnlock();
        }
        finally
        {
            IpcMutex.Unlock();
        }
        return null;
    }

    private Exception? DownLocked()
    {
        Exception? err = BindClose();
        if (err is not null)
        {
            LogError($"Bind close failed: {err.Message}");
        }
        _peersMu.RLock();
        foreach (Peer peer in _keyMap.Values)
        {
            peer.Stop();
        }
        _peersMu.RUnlock();
        return err;
    }

    /// <summary>Brings the device up (Up).</summary>
    public Exception? Up() => ChangeState(StateUp);

    /// <summary>Brings the device down (Down).</summary>
    public Exception? Down() => ChangeState(StateDown);

    /// <summary>Reports whether the handshake queue is under load (IsUnderLoad).</summary>
    public bool IsUnderLoad()
    {
        long now = _clock.Now();
        bool underLoad = HandshakeQueue.C.Count >= QueueHandshakeSize / 8;
        if (underLoad)
        {
            Volatile.Write(ref _underLoadUntil, now + UnderLoadAfterTime);
            return true;
        }
        return Volatile.Read(ref _underLoadUntil) > now;
    }

    /// <summary>Sets the static private key (SetPrivateKey).</summary>
    public Exception? SetPrivateKey(NoisePrivateKey sk)
    {
        _staticIdentity.Lock();
        try
        {
            if (sk.KeyEquals(_staticPrivateKey))
            {
                return null;
            }
            _peersMu.Lock();
            List<Peer> lockedPeers = new(_keyMap.Count);
            foreach (Peer peer in _keyMap.Values)
            {
                peer.HandshakeState.Mutex.RLock();
                lockedPeers.Add(peer);
            }

            NoisePublicKey publicKey = sk.PublicKey();
            foreach (KeyValuePair<NoisePublicKey, Peer> kv in _keyMap.ToArray())
            {
                if (kv.Value.HandshakeState.RemoteStatic.KeyEquals(publicKey))
                {
                    kv.Value.HandshakeState.Mutex.RUnlock();
                    RemovePeerLocked(kv.Value, kv.Key);
                    kv.Value.HandshakeState.Mutex.RLock();
                }
            }

            _staticPrivateKey = sk;
            _staticPublicKey = publicKey;
            _cookieChecker.Init(publicKey);

            List<Peer> expiredPeers = new(_keyMap.Count);
            foreach (Peer peer in _keyMap.Values)
            {
                Handshake handshake = peer.HandshakeState;
                _staticPrivateKey.SharedSecret(handshake.RemoteStatic, handshake.PrecomputedStaticStatic);
                expiredPeers.Add(peer);
            }
            foreach (Peer peer in lockedPeers)
            {
                peer.HandshakeState.Mutex.RUnlock();
            }
            _peersMu.Unlock();
            foreach (Peer peer in expiredPeers)
            {
                peer.ExpireCurrentKeypairs();
            }
            return null;
        }
        finally
        {
            _staticIdentity.Unlock();
        }
    }

    /// <summary>The largest batch of the bind and the tun (BatchSize).</summary>
    public int BatchSize()
    {
        int size = NetBind!.BatchSize();
        int dSize = TunDevice.BatchSize();
        return Math.Max(size, dSize);
    }

    /// <summary>Returns the peer with public key pk, or null (LookupPeer).</summary>
    public Peer? LookupPeer(in NoisePublicKey pk)
    {
        _peersMu.RLock();
        _keyMap.TryGetValue(pk, out Peer? peer);
        _peersMu.RUnlock();
        return peer;
    }

    /// <summary>Removes the peer with public key key (RemovePeer).</summary>
    public void RemovePeer(NoisePublicKey key)
    {
        _peersMu.Lock();
        if (_keyMap.TryGetValue(key, out Peer? peer))
        {
            RemovePeerLocked(peer, key);
        }
        _peersMu.Unlock();
    }

    /// <summary>Removes every peer (RemoveAllPeers).</summary>
    public void RemoveAllPeers()
    {
        _peersMu.Lock();
        foreach (KeyValuePair<NoisePublicKey, Peer> kv in _keyMap.ToArray())
        {
            RemovePeerLocked(kv.Value, kv.Key);
        }
        _keyMap = [];
        _peersMu.Unlock();
    }

    /// <summary>Closes the device and stops its workers (Close).</summary>
    public void Close()
    {
        lock (_stateMu)
        {
            IpcMutex.Lock();
            try
            {
                if (IsClosed)
                {
                    return;
                }
                Volatile.Write(ref _state, (int)StateClosed);
                LogVerbose("Device closing");

                TunDevice.Close();
                DownLocked();

                RemoveAllPeers();

                EncryptionQueue.Done();
                DecryptionQueue.Done();
                HandshakeQueue.Done();
                _stateStopping.Wait();

                _limiter.Close();

                LogVerbose("Device closed");
                _closed.Set();
            }
            finally
            {
                IpcMutex.Unlock();
            }
        }
    }

    /// <summary>A handle set once the device closes (Wait).</summary>
    public WaitHandle Wait() => _closed.WaitHandle;

    /// <summary>Sends keepalives to peers with a live current keypair (SendKeepalivesToPeersWithCurrentKeypair).</summary>
    public void SendKeepalivesToPeersWithCurrentKeypair()
    {
        if (!IsUp)
        {
            return;
        }
        _peersMu.RLock();
        foreach (Peer peer in _keyMap.Values)
        {
            peer.KeypairsState.Mu.RLock();
            Keypair? cur = peer.KeypairsState.CurrentKp;
            bool sendKeepalive = cur is not null && !(cur.Created + RejectAfterTime < _clock.Now());
            peer.KeypairsState.Mu.RUnlock();
            if (sendKeepalive)
            {
                peer.SendKeepalive();
            }
        }
        _peersMu.RUnlock();
    }

    private Exception? CloseBindLocked()
    {
        Exception? err = null;
        if (NetBind is not null)
        {
            err = NetBind.Close();
        }
        _netStopping.Wait();
        return err;
    }

    /// <summary>The bind (Bind).</summary>
    public IBind? Bind()
    {
        NetMu.Lock();
        IBind? b = NetBind;
        NetMu.Unlock();
        return b;
    }

    /// <summary>Sets the socket mark (BindSetMark).</summary>
    public Exception? BindSetMark(uint mark)
    {
        NetMu.Lock();
        try
        {
            if (_netFwmark == mark)
            {
                return null;
            }
            _netFwmark = mark;
            if (IsUp && NetBind is not null)
            {
                Exception? err = NetBind.SetMark(mark);
                if (err is not null)
                {
                    return err;
                }
            }
            _peersMu.RLock();
            foreach (Peer peer in _keyMap.Values)
            {
                peer.MarkEndpointSrcForClearing();
            }
            _peersMu.RUnlock();
            return null;
        }
        finally
        {
            NetMu.Unlock();
        }
    }

    /// <summary>Reopens the bind and restarts the receivers (BindUpdate).</summary>
    public Exception? BindUpdate()
    {
        NetMu.Lock();
        try
        {
            Exception? err = CloseBindLocked();
            if (err is not null)
            {
                return err;
            }
            if (!IsUp)
            {
                return null;
            }
            err = NetBind!.Open(_netPort, out ReceiveFunc[] recvFns, out ushort port);
            if (err is not null)
            {
                _netPort = 0;
                return err;
            }
            _netPort = port;
            if (_netFwmark != 0)
            {
                err = NetBind.SetMark(_netFwmark);
                if (err is not null)
                {
                    return err;
                }
            }
            _peersMu.RLock();
            foreach (Peer peer in _keyMap.Values)
            {
                peer.MarkEndpointSrcForClearing();
            }
            _peersMu.RUnlock();

            _netStopping.Add(recvFns.Length);
            DecryptionQueue.Add(recvFns.Length);
            HandshakeQueue.Add(recvFns.Length);
            int batchSize = NetBind.BatchSize();
            foreach (ReceiveFunc fn in recvFns)
            {
                ReceiveFunc f = fn;
                StartThread("wg-receive", () => RoutineReceiveIncoming(batchSize, f));
            }
            LogVerbose("UDP bind has been updated");
            return null;
        }
        finally
        {
            NetMu.Unlock();
        }
    }

    /// <summary>Closes the bind (BindClose).</summary>
    public Exception? BindClose()
    {
        NetMu.Lock();
        Exception? err = CloseBindLocked();
        NetMu.Unlock();
        return err;
    }

    internal ushort NetPort => _netPort;

    internal uint NetFwmark => _netFwmark;

    // Pools (pools.go).
    internal InboundContainer GetInboundElementsContainer()
    {
        InboundContainer c = _inboundContainers.Get();
        c.Gate.Reset();
        return c;
    }

    internal void PutInboundElementsContainer(InboundContainer c)
    {
        c.Elems.Clear();
        _inboundContainers.Put(c);
    }

    internal OutboundContainer GetOutboundElementsContainer()
    {
        OutboundContainer c = _outboundContainers.Get();
        c.Gate.Reset();
        return c;
    }

    internal void PutOutboundElementsContainer(OutboundContainer c)
    {
        c.Elems.Clear();
        _outboundContainers.Put(c);
    }

    internal byte[] GetMessageBuffer() => _messageBuffers.Get();

    internal void PutMessageBuffer(byte[] b) => _messageBuffers.Put(b);

    internal InboundElement GetInboundElement() => _inboundElements.Get();

    internal void PutInboundElement(InboundElement e)
    {
        e.ClearPointers();
        _inboundElements.Put(e);
    }

    internal OutboundElement GetOutboundElement() => _outboundElements.Get();

    internal void PutOutboundElement(OutboundElement e)
    {
        e.ClearPointers();
        _outboundElements.Put(e);
    }

    internal OutboundElement NewOutboundElement()
    {
        OutboundElement e = GetOutboundElement();
        e.Buffer = GetMessageBuffer();
        e.Nonce = 0;
        return e;
    }

    internal void FlushInboundQueue(GoChan<InboundContainer?> q)
    {
        while (q.TryReceive(out InboundContainer? c))
        {
            if (c is null)
            {
                continue;
            }
            c.Gate.Lock();
            foreach (InboundElement e in c.Elems)
            {
                PutMessageBuffer(e.Buffer);
                PutInboundElement(e);
            }
            PutInboundElementsContainer(c);
        }
    }

    internal void FlushOutboundQueue(GoChan<OutboundContainer?> q)
    {
        while (q.TryReceive(out OutboundContainer? c))
        {
            if (c is null)
            {
                continue;
            }
            c.Gate.Lock();
            foreach (OutboundElement e in c.Elems)
            {
                PutMessageBuffer(e.Buffer);
                PutOutboundElement(e);
            }
            PutOutboundElementsContainer(c);
        }
    }

    // RoutineTUNEventReader (tun.go).
    private void RoutineTUNEventReader()
    {
        LogVerbose("Routine: event worker - started");
        System.Threading.Channels.ChannelReader<TunEvent> events = TunDevice.Events();
        while (true)
        {
            TunEvent ev;
            try
            {
                if (!events.TryRead(out ev))
                {
                    if (!events.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
                    {
                        break;
                    }
                    continue;
                }
            }
            catch (System.Threading.Channels.ChannelClosedException)
            {
                break;
            }
            if ((ev & TunEvent.MTUUpdate) != 0)
            {
                Exception? err = TunDevice.MTU(out long mtu);
                if (err is not null)
                {
                    LogError($"Failed to load updated MTU of device: {err.Message}");
                    continue;
                }
                if (mtu < 0)
                {
                    LogError($"MTU not updated to negative value: {mtu}");
                    continue;
                }
                string tooLarge = "";
                if (mtu > MaxContentSize)
                {
                    tooLarge = $" (too large, capped at {MaxContentSize})";
                    mtu = MaxContentSize;
                }
                int old = Interlocked.Exchange(ref _mtu, (int)mtu);
                if (old != mtu)
                {
                    LogVerbose($"MTU updated: {mtu}{tooLarge}");
                }
            }
            if ((ev & TunEvent.Up) != 0)
            {
                LogVerbose("Interface up requested");
                Up();
            }
            if ((ev & TunEvent.Down) != 0)
            {
                LogVerbose("Interface down requested");
                Down();
            }
        }
        LogVerbose("Routine: event worker - stopped");
    }
}
