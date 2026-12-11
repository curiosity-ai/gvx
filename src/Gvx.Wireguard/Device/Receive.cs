// Port of golang.zx2c4.com/wireguard/device/receive.go.

using System.Buffers.Binary;
using Gvx.Wireguard.Conn;
using Gvx.Wireguard.Crypto;

namespace Gvx.Wireguard;

public sealed partial class Device
{
    private void RoutineReceiveIncoming(int maxBatchSize, ReceiveFunc recv)
    {
        const string recvName = "receive";
        LogVerbose($"Routine: receive incoming {recvName} - started");
        var bufsArrs = new byte[]?[maxBatchSize];
        var bufs = new Memory<byte>[maxBatchSize];
        var sizes = new int[maxBatchSize];
        var endpoints = new IEndpoint?[maxBatchSize];
        int deathSpiral = 0;
        var elemsByPeer = new Dictionary<Peer, InboundContainer>(maxBatchSize);
        for (int i = 0; i < maxBatchSize; i++)
        {
            bufsArrs[i] = GetMessageBuffer();
            bufs[i] = bufsArrs[i];
        }
        try
        {
            while (true)
            {
                Exception? err = recv(bufs, sizes, endpoints, out int count);
                if (err is not null)
                {
                    if (ReferenceEquals(err, Conn.Conn.ErrClosed) || err is ObjectDisposedException)
                    {
                        return;
                    }
                    LogVerbose($"Failed to receive {recvName} packet: {err.Message}");
                    if (err is System.Net.Sockets.SocketException se && se.SocketErrorCode != System.Net.Sockets.SocketError.Interrupted)
                    {
                        return;
                    }
                    if (deathSpiral < 10)
                    {
                        deathSpiral++;
                        Thread.Sleep(333);
                        continue;
                    }
                    return;
                }
                deathSpiral = 0;

                for (int i = 0; i < count; i++)
                {
                    int size = sizes[i];
                    if (size < MinMessageSize)
                    {
                        continue;
                    }
                    byte[] buf = bufsArrs[i]!;
                    uint msgType = BinaryPrimitives.ReadUInt32LittleEndian(buf);
                    switch (msgType)
                    {
                        case Noise.MessageTransportType:
                            {
                                if (size < Noise.MessageTransportSize)
                                {
                                    continue;
                                }
                                uint receiver = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(Noise.MessageTransportOffsetReceiver));
                                IndexTableEntry value = _indexTable.Lookup(receiver);
                                Keypair? keypair = value.Keypair;
                                if (keypair is null)
                                {
                                    continue;
                                }
                                if (keypair.Created + RejectAfterTime < _clock.Now())
                                {
                                    continue;
                                }
                                if (!keypair.TryAcquire())
                                {
                                    continue;
                                }
                                Peer peer = value.Peer!;
                                InboundElement elem = GetInboundElement();
                                elem.Buffer = buf;
                                elem.PacketOff = 0;
                                elem.PacketLen = size;
                                elem.Keypair = keypair;
                                elem.Endpoint = endpoints[i];
                                elem.Counter = 0;
                                if (!elemsByPeer.TryGetValue(peer, out InboundContainer? forPeer))
                                {
                                    forPeer = GetInboundElementsContainer();
                                    forPeer.Gate.Lock();
                                    elemsByPeer[peer] = forPeer;
                                }
                                forPeer.Elems.Add(elem);
                                bufsArrs[i] = GetMessageBuffer();
                                bufs[i] = bufsArrs[i];
                                continue;
                            }
                        case Noise.MessageInitiationType:
                            if (size != Noise.MessageInitiationSize)
                            {
                                continue;
                            }
                            break;
                        case Noise.MessageResponseType:
                            if (size != Noise.MessageResponseSize)
                            {
                                continue;
                            }
                            break;
                        case Noise.MessageCookieReplyType:
                            if (size != Noise.MessageCookieReplySize)
                            {
                                continue;
                            }
                            break;
                        default:
                            LogVerbose("Received message with unknown type");
                            continue;
                    }
                    var he = new HandshakeElement { MsgType = msgType, Buffer = buf, PacketLen = size, Endpoint = endpoints[i] };
                    if (HandshakeQueue.C.TrySend(he))
                    {
                        bufsArrs[i] = GetMessageBuffer();
                        bufs[i] = bufsArrs[i];
                    }
                }
                Array.Clear(endpoints);

                foreach (KeyValuePair<Peer, InboundContainer> kv in elemsByPeer)
                {
                    if (kv.Key.IsRunning)
                    {
                        kv.Key.Inbound.Send(kv.Value);
                        DecryptionQueue.C.Send(kv.Value);
                    }
                    else
                    {
                        foreach (InboundElement elem in kv.Value.Elems)
                        {
                            PutMessageBuffer(elem.Buffer);
                            PutInboundElement(elem);
                        }
                        PutInboundElementsContainer(kv.Value);
                    }
                }
                elemsByPeer.Clear();
            }
        }
        finally
        {
            for (int i = 0; i < maxBatchSize; i++)
            {
                if (bufsArrs[i] is { } b)
                {
                    PutMessageBuffer(b);
                }
            }
            LogVerbose($"Routine: receive incoming {recvName} - stopped");
            DecryptionQueue.Done();
            HandshakeQueue.Done();
            _netStopping.Done();
        }
    }

    private void RoutineDecryption(int id)
    {
        Span<byte> nonce = stackalloc byte[ChaChaPoly.NonceSize];
        nonce.Clear();
        LogVerbose($"Routine: decryption worker {id} - started");
        while (DecryptionQueue.C.Receive(out InboundContainer c))
        {
            foreach (InboundElement elem in c.Elems)
            {
                Span<byte> packet = elem.Buffer.AsSpan(0, elem.PacketLen);
                elem.Counter = BinaryPrimitives.ReadUInt64LittleEndian(packet[Noise.MessageTransportOffsetCounter..]);
                BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], elem.Counter);
                Span<byte> content = packet[Noise.MessageTransportOffsetContent..];
                if (elem.Keypair!.Receive.Open(nonce, content, content))
                {
                    elem.PacketOff = Noise.MessageTransportOffsetContent;
                    elem.PacketLen = content.Length - ChaChaPoly.TagSize;
                }
                else
                {
                    elem.PacketLen = -1;
                }
            }
            c.Gate.Unlock();
        }
        LogVerbose($"Routine: decryption worker {id} - stopped");
    }

    private void RoutineHandshake(int id)
    {
        LogVerbose($"Routine: handshake worker {id} - started");
        Span<byte> src = stackalloc byte[64];
        try
        {
            while (HandshakeQueue.C.Receive(out HandshakeElement elem))
            {
                HandleHandshake(elem, src);
                PutMessageBuffer(elem.Buffer);
            }
        }
        finally
        {
            LogVerbose($"Routine: handshake worker {id} - stopped");
            EncryptionQueue.Done();
        }
    }

    private void HandleHandshake(in HandshakeElement elem, Span<byte> src)
    {
        ReadOnlySpan<byte> packet = elem.Buffer.AsSpan(0, elem.PacketLen);
        switch (elem.MsgType)
        {
            case Noise.MessageCookieReplyType:
                {
                    IndexTableEntry entry = _indexTable.Lookup(BinaryPrimitives.ReadUInt32LittleEndian(packet[4..]));
                    if (entry.Peer is null)
                    {
                        return;
                    }
                    Peer peer = entry.Peer;
                    if (peer.IsRunning)
                    {
                        LogVerbose($"Receiving cookie response from {elem.Endpoint!.DstToString()}");
                        if (!peer.CookieGen.ConsumeReply(packet))
                        {
                            LogVerbose("Could not decrypt invalid cookie response");
                        }
                    }
                    return;
                }
            case Noise.MessageInitiationType:
            case Noise.MessageResponseType:
                if (!_cookieChecker.CheckMAC1(packet))
                {
                    LogVerbose("Received packet with invalid mac1");
                    return;
                }
                if (IsUnderLoad())
                {
                    int n = elem.Endpoint!.DstToBytes(src);
                    if (!_cookieChecker.CheckMAC2(packet, src[..n]))
                    {
                        SendHandshakeCookie(elem);
                        return;
                    }
                    if (!_limiter.Allow(elem.Endpoint.DstIP()))
                    {
                        return;
                    }
                }
                break;
            default:
                LogError("Invalid packet ended up in the handshake queue");
                return;
        }

        if (elem.MsgType == Noise.MessageInitiationType)
        {
            Peer? peer = ConsumeMessageInitiation(packet);
            if (peer is null)
            {
                LogVerbose($"Received invalid initiation message from {elem.Endpoint!.DstToString()}");
                return;
            }
            peer.TimersAnyAuthenticatedPacketTraversal();
            peer.TimersAnyAuthenticatedPacketReceived();
            peer.SetEndpointFromPacket(elem.Endpoint);
            LogVerbose($"{peer} - Received handshake initiation");
            peer.AddRxBytes((ulong)packet.Length);
            peer.SendHandshakeResponse();
        }
        else
        {
            Peer? peer = ConsumeMessageResponse(packet);
            if (peer is null)
            {
                LogVerbose($"Received invalid response message from {elem.Endpoint!.DstToString()}");
                return;
            }
            peer.SetEndpointFromPacket(elem.Endpoint);
            LogVerbose($"{peer} - Received handshake response");
            peer.AddRxBytes((ulong)packet.Length);
            peer.TimersAnyAuthenticatedPacketTraversal();
            peer.TimersAnyAuthenticatedPacketReceived();
            Exception? err = peer.BeginSymmetricSession();
            if (err is not null)
            {
                LogError($"{peer} - Failed to derive keypair: {err.Message}");
                return;
            }
            peer.TimersSessionDerived();
            peer.TimersHandshakeComplete();
            peer.SendKeepalive();
        }
    }
}

public sealed partial class Peer
{
    private void KeepKeyFreshReceiving()
    {
        if (SentLastMinuteHandshake)
        {
            return;
        }
        Keypair? keypair = KeypairsState.Current();
        if (keypair is not null && keypair.IsInitiator && _device.Clock.Now() - keypair.Created > (Device.RejectAfterTime - Device.KeepaliveTimeout - Device.RekeyTimeout))
        {
            SentLastMinuteHandshake = true;
            SendHandshakeInitiation(false);
        }
    }

    private void RoutineSequentialReceiver(int maxBatchSize)
    {
        Device device = _device;
        device.LogVerbose($"{this} - Routine: sequential receiver - started");
        var bufs = new ReadOnlyMemory<byte>[maxBatchSize];
        try
        {
            while (Inbound.Receive(out InboundContainer? c))
            {
                if (c is null)
                {
                    return;
                }
                c.Gate.Lock();
                int validTailPacket = -1;
                bool dataPacketReceived = false;
                ulong rxBytesLen = 0;
                int nbufs = 0;
                List<InboundElement> elems = c.Elems;
                for (int i = 0; i < elems.Count; i++)
                {
                    InboundElement elem = elems[i];
                    if (elem.PacketLen < 0)
                    {
                        continue;
                    }
                    if (!elem.Keypair!.ReplayFilter.ValidateCounter(elem.Counter, Device.RejectAfterMessages))
                    {
                        continue;
                    }
                    validTailPacket = i;
                    if (ReceivedWithKeypair(elem.Keypair))
                    {
                        SetEndpointFromPacket(elem.Endpoint);
                        TimersHandshakeComplete();
                        SendStagedPackets();
                    }
                    rxBytesLen += (ulong)(elem.PacketLen + Device.MinMessageSize);

                    if (elem.PacketLen == 0)
                    {
                        device.LogVerbose($"{this} - Receiving keepalive packet");
                        continue;
                    }
                    dataPacketReceived = true;

                    ReadOnlySpan<byte> packet = elem.Buffer.AsSpan(elem.PacketOff, elem.PacketLen);
                    switch (packet[0] >> 4)
                    {
                        case 4:
                            {
                                if (packet.Length < 20)
                                {
                                    continue;
                                }
                                int length = BinaryPrimitives.ReadUInt16BigEndian(packet[2..]);
                                if (length > packet.Length || length < 20)
                                {
                                    continue;
                                }
                                elem.PacketLen = length;
                                if (device.AllowedIps.Lookup(packet.Slice(12, 4)) != this)
                                {
                                    device.LogVerbose($"IPv4 packet with disallowed source address from {this}");
                                    continue;
                                }
                                break;
                            }
                        case 6:
                            {
                                if (packet.Length < 40)
                                {
                                    continue;
                                }
                                int length = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(packet[4..]) + 40);
                                if (length > packet.Length)
                                {
                                    continue;
                                }
                                elem.PacketLen = length;
                                if (device.AllowedIps.Lookup(packet.Slice(8, 16)) != this)
                                {
                                    device.LogVerbose($"IPv6 packet with disallowed source address from {this}");
                                    continue;
                                }
                                break;
                            }
                        default:
                            device.LogVerbose($"Packet with invalid IP version from {this}");
                            continue;
                    }
                    if (nbufs == bufs.Length)
                    {
                        Array.Resize(ref bufs, nbufs * 2);
                    }
                    bufs[nbufs++] = new ReadOnlyMemory<byte>(elem.Buffer, 0, Noise.MessageTransportOffsetContent + elem.PacketLen);
                }

                Interlocked.Add(ref _rxBytes, (long)rxBytesLen);
                if (validTailPacket >= 0)
                {
                    SetEndpointFromPacket(elems[validTailPacket].Endpoint);
                    KeepKeyFreshReceiving();
                    TimersAnyAuthenticatedPacketTraversal();
                    TimersAnyAuthenticatedPacketReceived();
                }
                if (dataPacketReceived)
                {
                    TimersDataReceived();
                }
                if (nbufs > 0)
                {
                    Exception? err = device.TunDevice.Write(bufs.AsSpan(0, nbufs), Noise.MessageTransportOffsetContent, out _);
                    if (err is not null && !device.IsClosed)
                    {
                        device.LogError($"Failed to write packets to TUN device: {err.Message}");
                    }
                }
                Array.Clear(bufs, 0, nbufs);
                foreach (InboundElement elem in elems)
                {
                    device.PutMessageBuffer(elem.Buffer);
                    device.PutInboundElement(elem);
                }
                device.PutInboundElementsContainer(c);
            }
        }
        finally
        {
            device.LogVerbose($"{this} - Routine: sequential receiver - stopped");
            _stopping.Done();
        }
    }
}
