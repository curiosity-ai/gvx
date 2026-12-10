// Port of golang.zx2c4.com/wireguard/device/peer.go and timers.go.

using Gvx.Wireguard.Conn;

namespace Gvx.Wireguard;

/// <summary>A peer timer (Timer): a clock timer guarded against stale firings.</summary>
internal sealed class PeerTimer
{
    private readonly IClockTimer _timer;
    private readonly Lock _modifying = new();
    private readonly Lock _running = new();
    private bool _isPending;

    public PeerTimer(IClock clock, Peer peer, Action<Peer> expiration)
    {
        _timer = clock.NewTimer(() =>
        {
            lock (_running)
            {
                lock (_modifying)
                {
                    if (!_isPending)
                    {
                        return;
                    }
                    _isPending = false;
                }
                expiration(peer);
            }
        });
    }

    public void Mod(long d)
    {
        lock (_modifying)
        {
            _isPending = true;
            _timer.Reset(d);
        }
    }

    public void Del()
    {
        lock (_modifying)
        {
            _isPending = false;
            _timer.Stop();
        }
    }

    public void DelSync()
    {
        Del();
        lock (_running)
        {
            Del();
        }
    }

    public bool IsPending
    {
        get
        {
            lock (_modifying)
            {
                return _isPending;
            }
        }
    }
}

/// <summary>A WireGuard peer (Peer).</summary>
public sealed partial class Peer
{
    private int _isRunning;
    internal readonly Keypairs KeypairsState = new();
    internal readonly Handshake HandshakeState = new();
    private readonly Device _device;
    private readonly WaitGroup _stopping = new();
    private long _txBytes;
    private long _rxBytes;
    private long _lastHandshakeNano;

    private readonly Lock _endpointMu = new();
    private IEndpoint? _endpoint;
    private bool _clearSrcOnTx;
    internal bool DisableRoaming;

    private readonly PeerTimer _retransmitHandshake;
    private readonly PeerTimer _sendKeepalive;
    private readonly PeerTimer _newHandshake;
    private readonly PeerTimer _zeroKeyMaterial;
    private readonly PeerTimer _persistentKeepalive;
    private int _handshakeAttempts;
    private int _needAnotherKeepalive;
    private int _sentLastMinuteHandshake;

    private readonly Lock _stateMu = new();

    internal readonly GoChan<OutboundContainer> Staged;
    internal readonly GoChan<OutboundContainer?> Outbound;
    internal readonly GoChan<InboundContainer?> Inbound;

    internal readonly CookieGenerator CookieGen = new();
    internal readonly LinkedList<TrieEntry> TrieEntries = new();
    private int _persistentKeepaliveInterval;

    // A placeholder peer (&Peer{} in uapi.go) that belongs to no device.
    internal Peer()
    {
        _device = null!;
        Staged = null!;
        Outbound = null!;
        Inbound = null!;
        _retransmitHandshake = _sendKeepalive = _newHandshake = _zeroKeyMaterial = _persistentKeepalive = null!;
    }

    internal Peer(Device device, in NoisePublicKey pk)
    {
        _device = device;
        CookieGen.Clock = device.Clock;
        CookieGen.Init(pk);
        Outbound = new GoChan<OutboundContainer?>(Device.QueueOutboundSize);
        Inbound = new GoChan<InboundContainer?>(Device.QueueInboundSize);
        Staged = new GoChan<OutboundContainer>(Device.QueueStagedSize);
        IClock clock = device.Clock;
        _retransmitHandshake = new PeerTimer(clock, this, ExpiredRetransmitHandshake);
        _sendKeepalive = new PeerTimer(clock, this, ExpiredSendKeepalive);
        _newHandshake = new PeerTimer(clock, this, ExpiredNewHandshake);
        _zeroKeyMaterial = new PeerTimer(clock, this, ExpiredZeroKeyMaterial);
        _persistentKeepalive = new PeerTimer(clock, this, ExpiredPersistentKeepalive);
    }

    internal Device DeviceRef => _device;

    /// <summary>Reports whether the peer's routines run (isRunning).</summary>
    public bool IsRunning => Volatile.Read(ref _isRunning) != 0;

    /// <summary>Bytes sent to the peer (txBytes).</summary>
    public ulong TxBytes => (ulong)Volatile.Read(ref _txBytes);

    /// <summary>Bytes received from the peer (rxBytes).</summary>
    public ulong RxBytes => (ulong)Volatile.Read(ref _rxBytes);

    internal void AddRxBytes(ulong n) => Interlocked.Add(ref _rxBytes, (long)n);

    /// <summary>The wall time of the last handshake in Unix nanoseconds (lastHandshakeNano).</summary>
    public long LastHandshakeNano => Volatile.Read(ref _lastHandshakeNano);

    /// <summary>The persistent keepalive interval in seconds.</summary>
    public uint PersistentKeepaliveInterval => (uint)Volatile.Read(ref _persistentKeepaliveInterval);

    internal uint SwapPersistentKeepaliveInterval(uint v) => (uint)Interlocked.Exchange(ref _persistentKeepaliveInterval, (int)v);

    /// <summary>The peer's public key.</summary>
    public NoisePublicKey RemoteStatic => HandshakeState.RemoteStatic;

    /// <summary>The current endpoint, or null.</summary>
    public IEndpoint? Endpoint
    {
        get
        {
            lock (_endpointMu)
            {
                return _endpoint;
            }
        }
    }

    internal void SetEndpointLocked(IEndpoint? ep)
    {
        lock (_endpointMu)
        {
            _endpoint = ep;
        }
    }

    internal void InitEndpoint()
    {
        lock (_endpointMu)
        {
            _endpoint = null;
            DisableRoaming = false;
            _clearSrcOnTx = false;
        }
    }

    internal void SetDisableRoaming(bool brokenRoaming)
    {
        lock (_endpointMu)
        {
            DisableRoaming = brokenRoaming && _endpoint is not null;
        }
    }

    /// <summary>Sends buffers to the peer's endpoint (SendBuffers).</summary>
    public Exception? SendBuffers(ReadOnlySpan<ReadOnlyMemory<byte>> buffers)
    {
        Device device = _device;
        device.NetMu.RLock();
        try
        {
            if (device.IsClosed)
            {
                return null;
            }
            IEndpoint? endpoint;
            lock (_endpointMu)
            {
                endpoint = _endpoint;
                if (endpoint is null)
                {
                    return new InvalidOperationException("no known endpoint for peer");
                }
                if (_clearSrcOnTx)
                {
                    endpoint.ClearSrc();
                    _clearSrcOnTx = false;
                }
            }
            Exception? err = device.NetBind!.Send(buffers, endpoint);
            if (err is null)
            {
                ulong total = 0;
                foreach (ReadOnlyMemory<byte> b in buffers)
                {
                    total += (ulong)b.Length;
                }
                Interlocked.Add(ref _txBytes, (long)total);
            }
            return err;
        }
        finally
        {
            device.NetMu.RUnlock();
        }
    }

    /// <summary>peer(xxxx, an ellipsis, yyyy), from the base64 public key (String).</summary>
    public override string ToString()
    {
        ReadOnlySpan<byte> src = HandshakeState.RemoteStatic.Bytes;
        static char B64(int input) =>
            (char)(byte)(input + 'A' + (((25 - input) >> 8) & 6) - (((51 - input) >> 8) & 75) - (((61 - input) >> 8) & 15) + (((62 - input) >> 8) & 3));
        Span<char> b = stackalloc char[14];
        "peer(".CopyTo(b);
        b[5] = B64((src[0] >> 2) & 63);
        b[6] = B64(((src[0] << 4) | (src[1] >> 4)) & 63);
        b[7] = B64(((src[1] << 2) | (src[2] >> 6)) & 63);
        b[8] = B64(src[2] & 63);
        b[9] = '\u2026';
        b[10] = B64(src[29] & 63);
        b[11] = B64((src[30] >> 2) & 63);
        b[12] = B64((((src[30] << 4) | (src[31] >> 4)) & 63));
        b[13] = B64((byte)(src[31] << 2) & 63);
        return string.Concat(b, ")");
    }

    /// <summary>Starts the peer's routines (Start).</summary>
    public void Start()
    {
        Device device = _device;
        if (device.IsClosed)
        {
            return;
        }
        lock (_stateMu)
        {
            if (IsRunning)
            {
                return;
            }
            device.LogVerbose($"{this} - Starting");
            _stopping.Wait();
            _stopping.Add(2);

            HandshakeState.Mutex.Lock();
            HandshakeState.LastSentHandshake = device.Clock.Now() - (Device.RekeyTimeout + 1_000_000_000);
            HandshakeState.Mutex.Unlock();

            device.EncryptionQueue.Add(1);
            TimersStart();
            device.FlushInboundQueue(Inbound);
            device.FlushOutboundQueue(Outbound);

            int batchSize = device.BatchSize();
            Device.StartThread("wg-peer-sender", () => RoutineSequentialSender(batchSize));
            Device.StartThread("wg-peer-receiver", () => RoutineSequentialReceiver(batchSize));
            Volatile.Write(ref _isRunning, 1);
        }
    }

    /// <summary>Drops every keypair and the handshake, and flushes staged packets (ZeroAndFlushAll).</summary>
    public void ZeroAndFlushAll()
    {
        Device device = _device;
        Keypairs keypairs = KeypairsState;
        keypairs.Mu.Lock();
        device.DeleteKeypair(keypairs.Previous);
        device.DeleteKeypair(keypairs.CurrentKp);
        device.DeleteKeypair(keypairs.LoadNext());
        keypairs.Previous = null;
        Volatile.Write(ref keypairs.CurrentKp, null);
        keypairs.StoreNext(null);
        keypairs.Mu.Unlock();

        Handshake handshake = HandshakeState;
        handshake.Mutex.Lock();
        device.IndexTableRef.Delete(handshake.LocalIndex);
        handshake.Clear();
        handshake.Mutex.Unlock();

        FlushStagedPackets();
    }

    /// <summary>Forces a new handshake before more data is sent (ExpireCurrentKeypairs).</summary>
    public void ExpireCurrentKeypairs()
    {
        Handshake handshake = HandshakeState;
        handshake.Mutex.Lock();
        _device.IndexTableRef.Delete(handshake.LocalIndex);
        handshake.Clear();
        handshake.LastSentHandshake = _device.Clock.Now() - (Device.RekeyTimeout + 1_000_000_000);
        handshake.Mutex.Unlock();

        Keypairs keypairs = KeypairsState;
        keypairs.Mu.Lock();
        keypairs.CurrentKp?.StoreSendNonce(Device.RejectAfterMessages);
        keypairs.LoadNext()?.StoreSendNonce(Device.RejectAfterMessages);
        keypairs.Mu.Unlock();
    }

    /// <summary>Stops the peer's routines and drops its keys (Stop).</summary>
    public void Stop()
    {
        lock (_stateMu)
        {
            if (Interlocked.Exchange(ref _isRunning, 0) == 0)
            {
                return;
            }
            _device.LogVerbose($"{this} - Stopping");
            TimersStop();
            Inbound.Send(null);
            Outbound.Send(null);
            _stopping.Wait();
            _device.EncryptionQueue.Done();
            ZeroAndFlushAll();
        }
    }

    /// <summary>Roams to the source of an authenticated packet (SetEndpointFromPacket).</summary>
    public void SetEndpointFromPacket(IEndpoint? endpoint)
    {
        lock (_endpointMu)
        {
            if (DisableRoaming)
            {
                return;
            }
            _clearSrcOnTx = false;
            _endpoint = endpoint;
        }
    }

    internal void MarkEndpointSrcForClearing()
    {
        lock (_endpointMu)
        {
            if (_endpoint is null)
            {
                return;
            }
            _clearSrcOnTx = true;
        }
    }

    // timers.go.
    private bool TimersActive() => IsRunning && _device is not null && _device.IsUp;

    private static void ExpiredRetransmitHandshake(Peer peer)
    {
        if ((uint)Volatile.Read(ref peer._handshakeAttempts) > Device.MaxTimerHandshakes)
        {
            peer._device.LogVerbose($"{peer} - Handshake did not complete after {Device.MaxTimerHandshakes + 2} attempts, giving up");
            if (peer.TimersActive())
            {
                peer._sendKeepalive.Del();
            }
            peer.FlushStagedPackets();
            if (peer.TimersActive() && !peer._zeroKeyMaterial.IsPending)
            {
                peer._zeroKeyMaterial.Mod(Device.RejectAfterTime * 3);
            }
        }
        else
        {
            Interlocked.Increment(ref peer._handshakeAttempts);
            peer._device.LogVerbose($"{peer} - Handshake did not complete after {Device.RekeyTimeout / 1_000_000_000} seconds, retrying (try {Volatile.Read(ref peer._handshakeAttempts) + 1})");
            peer.MarkEndpointSrcForClearing();
            peer.SendHandshakeInitiation(true);
        }
    }

    private static void ExpiredSendKeepalive(Peer peer)
    {
        peer.SendKeepalive();
        if (Volatile.Read(ref peer._needAnotherKeepalive) != 0)
        {
            Volatile.Write(ref peer._needAnotherKeepalive, 0);
            if (peer.TimersActive())
            {
                peer._sendKeepalive.Mod(Device.KeepaliveTimeout);
            }
        }
    }

    private static void ExpiredNewHandshake(Peer peer)
    {
        peer._device.LogVerbose($"{peer} - Retrying handshake because we stopped hearing back after {(Device.KeepaliveTimeout + Device.RekeyTimeout) / 1_000_000_000} seconds");
        peer.MarkEndpointSrcForClearing();
        peer.SendHandshakeInitiation(false);
    }

    private static void ExpiredZeroKeyMaterial(Peer peer)
    {
        peer._device.LogVerbose($"{peer} - Removing all keys, since we haven't received a new one in {Device.RejectAfterTime * 3 / 1_000_000_000} seconds");
        peer.ZeroAndFlushAll();
    }

    private static void ExpiredPersistentKeepalive(Peer peer)
    {
        if (peer.PersistentKeepaliveInterval > 0)
        {
            peer.SendKeepalive();
        }
    }

    private long Jitter() => _device.Clock.Jitter(Device.RekeyTimeoutJitterMaxMs) * 1_000_000L;

    internal void TimersDataSent()
    {
        if (TimersActive() && !_newHandshake.IsPending)
        {
            _newHandshake.Mod(Device.KeepaliveTimeout + Device.RekeyTimeout + Jitter());
        }
    }

    internal void TimersDataReceived()
    {
        if (TimersActive())
        {
            if (!_sendKeepalive.IsPending)
            {
                _sendKeepalive.Mod(Device.KeepaliveTimeout);
            }
            else
            {
                Volatile.Write(ref _needAnotherKeepalive, 1);
            }
        }
    }

    internal void TimersAnyAuthenticatedPacketSent()
    {
        if (TimersActive())
        {
            _sendKeepalive.Del();
        }
    }

    internal void TimersAnyAuthenticatedPacketReceived()
    {
        if (TimersActive())
        {
            _newHandshake.Del();
        }
    }

    internal void TimersHandshakeInitiated()
    {
        if (TimersActive())
        {
            _retransmitHandshake.Mod(Device.RekeyTimeout + Jitter());
        }
    }

    internal void TimersHandshakeComplete()
    {
        if (TimersActive())
        {
            _retransmitHandshake.Del();
        }
        Volatile.Write(ref _handshakeAttempts, 0);
        Volatile.Write(ref _sentLastMinuteHandshake, 0);
        Volatile.Write(ref _lastHandshakeNano, _device.Clock.WallUnixNanos());
    }

    internal void TimersSessionDerived()
    {
        if (TimersActive())
        {
            _zeroKeyMaterial.Mod(Device.RejectAfterTime * 3);
        }
    }

    internal void TimersAnyAuthenticatedPacketTraversal()
    {
        uint keepalive = PersistentKeepaliveInterval;
        if (keepalive > 0 && TimersActive())
        {
            _persistentKeepalive.Mod(keepalive * 1_000_000_000L);
        }
    }

    private void TimersStart()
    {
        Volatile.Write(ref _handshakeAttempts, 0);
        Volatile.Write(ref _sentLastMinuteHandshake, 0);
        Volatile.Write(ref _needAnotherKeepalive, 0);
    }

    private void TimersStop()
    {
        _retransmitHandshake.DelSync();
        _sendKeepalive.DelSync();
        _newHandshake.DelSync();
        _zeroKeyMaterial.DelSync();
        _persistentKeepalive.DelSync();
    }

    internal bool SentLastMinuteHandshake
    {
        get => Volatile.Read(ref _sentLastMinuteHandshake) != 0;
        set => Volatile.Write(ref _sentLastMinuteHandshake, value ? 1 : 0);
    }

    internal void ResetHandshakeAttempts() => Volatile.Write(ref _handshakeAttempts, 0);
}

/// <summary>The peer half of Device.</summary>
public sealed partial class Device
{
    /// <summary>Adds a peer with public key pk (NewPeer).</summary>
    public Exception? NewPeer(NoisePublicKey pk, out Peer? peer)
    {
        peer = null;
        if (IsClosed)
        {
            return new InvalidOperationException("device closed");
        }
        _staticIdentity.RLock();
        _peersMu.Lock();
        try
        {
            if (_keyMap.Count >= MaxPeers)
            {
                return new InvalidOperationException("too many peers");
            }
            var p = new Peer(this, pk);
            if (_keyMap.ContainsKey(pk))
            {
                return new InvalidOperationException("adding existing peer");
            }
            Handshake handshake = p.HandshakeState;
            handshake.Mutex.Lock();
            _staticPrivateKey.SharedSecret(pk, handshake.PrecomputedStaticStatic);
            handshake.RemoteStatic = pk;
            handshake.Mutex.Unlock();
            p.InitEndpoint();
            _keyMap[pk] = p;
            peer = p;
            return null;
        }
        finally
        {
            _peersMu.Unlock();
            _staticIdentity.RUnlock();
        }
    }
}
