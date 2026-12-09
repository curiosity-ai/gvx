// Port of golang.zx2c4.com/wireguard/device/send.go.

using System.Buffers.Binary;
using Gvx.Wireguard.Crypto;

namespace Gvx.Wireguard;

public sealed partial class Peer
{
    /// <summary>Queues a keepalive unless packets are staged, then sends staged packets (SendKeepalive).</summary>
    public void SendKeepalive()
    {
        Device device = _device;
        if (Staged.Count == 0 && IsRunning)
        {
            OutboundElement elem = device.NewOutboundElement();
            elem.PacketOff = Noise.MessageTransportHeaderSize;
            elem.PacketLen = 0;
            OutboundContainer c = device.GetOutboundElementsContainer();
            c.Elems.Add(elem);
            if (Staged.TrySend(c))
            {
                device.LogVerbose($"{this} - Sending keepalive packet");
            }
            else
            {
                device.PutMessageBuffer(elem.Buffer);
                device.PutOutboundElement(elem);
                device.PutOutboundElementsContainer(c);
            }
        }
        SendStagedPackets();
    }

    /// <summary>Sends a handshake initiation unless one went out within RekeyTimeout (SendHandshakeInitiation).</summary>
    public Exception? SendHandshakeInitiation(bool isRetry)
    {
        Device device = _device;
        if (!isRetry)
        {
            ResetHandshakeAttempts();
        }
        HandshakeState.Mutex.RLock();
        if (WgTime.Since(device.Clock, HandshakeState.LastSentHandshake) < Device.RekeyTimeout)
        {
            HandshakeState.Mutex.RUnlock();
            return null;
        }
        HandshakeState.Mutex.RUnlock();

        HandshakeState.Mutex.Lock();
        if (WgTime.Since(device.Clock, HandshakeState.LastSentHandshake) < Device.RekeyTimeout)
        {
            HandshakeState.Mutex.Unlock();
            return null;
        }
        HandshakeState.LastSentHandshake = device.Clock.Now();
        HandshakeState.Mutex.Unlock();

        device.LogVerbose($"{this} - Sending handshake initiation");

        byte[] packet = new byte[Noise.MessageInitiationSize];
        Exception? err = device.CreateMessageInitiation(this, packet);
        if (err is not null)
        {
            device.LogError($"{this} - Failed to create initiation message: {err.Message}");
            return err;
        }
        CookieGen.AddMacs(packet);

        TimersAnyAuthenticatedPacketTraversal();
        TimersAnyAuthenticatedPacketSent();

        err = SendBuffers([packet]);
        if (err is not null)
        {
            device.LogError($"{this} - Failed to send handshake initiation: {err.Message}");
        }
        TimersHandshakeInitiated();
        return err;
    }

    /// <summary>Sends the response to a consumed initiation and derives the keypair (SendHandshakeResponse).</summary>
    public Exception? SendHandshakeResponse()
    {
        Device device = _device;
        HandshakeState.Mutex.Lock();
        HandshakeState.LastSentHandshake = device.Clock.Now();
        HandshakeState.Mutex.Unlock();

        device.LogVerbose($"{this} - Sending handshake response");

        byte[] packet = new byte[Noise.MessageResponseSize];
        Exception? err = device.CreateMessageResponse(this, packet);
        if (err is not null)
        {
            device.LogError($"{this} - Failed to create response message: {err.Message}");
            return err;
        }
        CookieGen.AddMacs(packet);

        err = BeginSymmetricSession();
        if (err is not null)
        {
            device.LogError($"{this} - Failed to derive keypair: {err.Message}");
            return err;
        }

        TimersSessionDerived();
        TimersAnyAuthenticatedPacketTraversal();
        TimersAnyAuthenticatedPacketSent();

        err = SendBuffers([packet]);
        if (err is not null)
        {
            device.LogError($"{this} - Failed to send handshake response: {err.Message}");
        }
        return err;
    }

    private void KeepKeyFreshSending()
    {
        Keypair? keypair = KeypairsState.Current();
        if (keypair is null)
        {
            return;
        }
        ulong nonce = keypair.LoadSendNonce();
        if (nonce > Device.RekeyAfterMessages || (keypair.IsInitiator && _device.Clock.Now() - keypair.Created > Device.RekeyAfterTime))
        {
            SendHandshakeInitiation(false);
        }
    }

    /// <summary>Queues a batch, dropping the oldest staged batch when full (StagePackets).</summary>
    internal void StagePackets(OutboundContainer elems)
    {
        Device device = _device;
        while (true)
        {
            if (Staged.TrySend(elems))
            {
                return;
            }
            if (Staged.TryReceive(out OutboundContainer? tooOld))
            {
                foreach (OutboundElement elem in tooOld!.Elems)
                {
                    device.PutMessageBuffer(elem.Buffer);
                    device.PutOutboundElement(elem);
                }
                device.PutOutboundElementsContainer(tooOld);
            }
        }
    }

    /// <summary>Assigns nonces to staged packets and queues them for encryption (SendStagedPackets).</summary>
    public void SendStagedPackets()
    {
        Device device = _device;
    top:
        if (Staged.Count == 0 || !device.IsUp)
        {
            return;
        }

        Keypair? keypair = KeypairsState.Current();
        if (keypair is not null && !keypair.TryAcquire())
        {
            keypair = null;
        }
        if (keypair is null || keypair.LoadSendNonce() >= Device.RejectAfterMessages || device.Clock.Now() - keypair.Created >= Device.RejectAfterTime)
        {
            keypair?.Release();
            SendHandshakeInitiation(false);
            return;
        }
        try
        {
            while (true)
            {
                OutboundContainer? ooo = null;
                if (!Staged.TryReceive(out OutboundContainer? c))
                {
                    return;
                }
                int i = 0;
                List<OutboundElement> elems = c!.Elems;
                for (int j = 0; j < elems.Count; j++)
                {
                    OutboundElement elem = elems[j];
                    elem.Peer = this;
                    elem.Nonce = keypair.NextSendNonce();
                    if (elem.Nonce >= Device.RejectAfterMessages)
                    {
                        keypair.StoreSendNonce(Device.RejectAfterMessages);
                        ooo ??= device.GetOutboundElementsContainer();
                        ooo.Elems.Add(elem);
                        continue;
                    }
                    elems[i] = elem;
                    i++;
                    keypair.TryAcquire();
                    elem.Keypair = keypair;
                }
                c.Gate.Lock();
                elems.RemoveRange(i, elems.Count - i);
                if (ooo is not null)
                {
                    StagePackets(ooo);
                }

                if (elems.Count == 0)
                {
                    device.PutOutboundElementsContainer(c);
                    goto restart;
                }

                if (IsRunning)
                {
                    Outbound.Send(c);
                    device.EncryptionQueue.C.Send(c);
                }
                else
                {
                    foreach (OutboundElement elem in elems)
                    {
                        device.PutMessageBuffer(elem.Buffer);
                        device.PutOutboundElement(elem);
                    }
                    device.PutOutboundElementsContainer(c);
                }

                if (ooo is not null)
                {
                    goto restart;
                }
            }
        }
        finally
        {
            keypair.Release();
        }
    restart:
        goto top;
    }

    /// <summary>Drops every staged packet (FlushStagedPackets).</summary>
    public void FlushStagedPackets()
    {
        Device device = _device;
        while (Staged.TryReceive(out OutboundContainer? c))
        {
            foreach (OutboundElement elem in c!.Elems)
            {
                device.PutMessageBuffer(elem.Buffer);
                device.PutOutboundElement(elem);
            }
            device.PutOutboundElementsContainer(c);
        }
    }

    private void RoutineSequentialSender(int maxBatchSize)
    {
        Device device = _device;
        device.LogVerbose($"{this} - Routine: sequential sender - started");
        var bufs = new ReadOnlyMemory<byte>[maxBatchSize];
        try
        {
            while (Outbound.Receive(out OutboundContainer? c))
            {
                if (c is null)
                {
                    return;
                }
                if (!IsRunning)
                {
                    c.Gate.Lock();
                    foreach (OutboundElement elem in c.Elems)
                    {
                        device.PutMessageBuffer(elem.Buffer);
                        device.PutOutboundElement(elem);
                    }
                    device.PutOutboundElementsContainer(c);
                    continue;
                }
                bool dataSent = false;
                c.Gate.Lock();
                int n = 0;
                foreach (OutboundElement elem in c.Elems)
                {
                    if (elem.PacketLen != Noise.MessageKeepaliveSize)
                    {
                        dataSent = true;
                    }
                    if (n == bufs.Length)
                    {
                        Array.Resize(ref bufs, n * 2);
                    }
                    bufs[n++] = new ReadOnlyMemory<byte>(elem.Buffer, elem.PacketOff, elem.PacketLen);
                }

                TimersAnyAuthenticatedPacketTraversal();
                TimersAnyAuthenticatedPacketSent();

                Exception? err = SendBuffers(bufs.AsSpan(0, n));
                if (dataSent)
                {
                    TimersDataSent();
                }
                Array.Clear(bufs, 0, n);
                foreach (OutboundElement elem in c.Elems)
                {
                    device.PutMessageBuffer(elem.Buffer);
                    device.PutOutboundElement(elem);
                }
                device.PutOutboundElementsContainer(c);
                if (err is not null)
                {
                    device.LogError($"{this} - Failed to send data packets: {err.Message}");
                    continue;
                }
                KeepKeyFreshSending();
            }
        }
        finally
        {
            device.LogVerbose($"{this} - Routine: sequential sender - stopped");
            _stopping.Done();
        }
    }
}

public sealed partial class Device
{
    /// <summary>Sends a cookie reply for a handshake refused under load (SendHandshakeCookie).</summary>
    internal Exception? SendHandshakeCookie(in HandshakeElement elem)
    {
        LogVerbose($"Sending cookie response for denied handshake message for {elem.Endpoint!.DstToString()}");
        ReadOnlySpan<byte> packet = elem.Buffer.AsSpan(0, elem.PacketLen);
        uint sender = BinaryPrimitives.ReadUInt32LittleEndian(packet[4..]);
        Span<byte> src = stackalloc byte[64];
        int n = elem.Endpoint.DstToBytes(src);
        byte[] reply = new byte[Noise.MessageCookieReplySize];
        _cookieChecker.CreateReply(packet, sender, src[..n], reply);
        NetBind!.Send([reply], elem.Endpoint);
        return null;
    }

    /// <summary>The padding that rounds packetSize up to a multiple of 16 within mtu (calculatePaddingSize).</summary>
    internal static int CalculatePaddingSize(int packetSize, int mtu)
    {
        int lastUnit = packetSize;
        if (mtu == 0)
        {
            return ((lastUnit + PaddingMultiple - 1) & ~(PaddingMultiple - 1)) - lastUnit;
        }
        if (lastUnit > mtu)
        {
            lastUnit %= mtu;
        }
        int paddedSize = (lastUnit + PaddingMultiple - 1) & ~(PaddingMultiple - 1);
        if (paddedSize > mtu)
        {
            paddedSize = mtu;
        }
        return paddedSize - lastUnit;
    }

    private void RoutineReadFromTUN()
    {
        LogVerbose("Routine: TUN reader - started");
        int batchSize = BatchSize();
        var elems = new OutboundElement?[batchSize];
        var bufs = new Memory<byte>[batchSize];
        var elemsByPeer = new Dictionary<Peer, OutboundContainer>(batchSize);
        var sizes = new int[batchSize];
        const int offset = Noise.MessageTransportHeaderSize;
        for (int i = 0; i < batchSize; i++)
        {
            elems[i] = NewOutboundElement();
            bufs[i] = elems[i]!.Buffer;
        }
        try
        {
            while (true)
            {
                Exception? readErr = TunDevice.Read(bufs, sizes, offset, out int count);
                for (int i = 0; i < count; i++)
                {
                    if (sizes[i] < 1)
                    {
                        continue;
                    }
                    OutboundElement elem = elems[i]!;
                    elem.PacketOff = offset;
                    elem.PacketLen = sizes[i];
                    ReadOnlySpan<byte> packet = elem.Buffer.AsSpan(offset, sizes[i]);
                    Peer? peer = null;
                    switch (packet[0] >> 4)
                    {
                        case 4:
                            if (packet.Length < 20)
                            {
                                continue;
                            }
                            peer = AllowedIps.Lookup(packet.Slice(16, 4));
                            break;
                        case 6:
                            if (packet.Length < 40)
                            {
                                continue;
                            }
                            peer = AllowedIps.Lookup(packet.Slice(24, 16));
                            break;
                        default:
                            LogVerbose("Received packet with unknown IP version");
                            break;
                    }
                    if (peer is null)
                    {
                        continue;
                    }
                    if (!elemsByPeer.TryGetValue(peer, out OutboundContainer? forPeer))
                    {
                        forPeer = GetOutboundElementsContainer();
                        elemsByPeer[peer] = forPeer;
                    }
                    forPeer.Elems.Add(elem);
                    elems[i] = NewOutboundElement();
                    bufs[i] = elems[i]!.Buffer;
                }

                foreach (KeyValuePair<Peer, OutboundContainer> kv in elemsByPeer)
                {
                    if (kv.Key.IsRunning)
                    {
                        kv.Key.StagePackets(kv.Value);
                        kv.Key.SendStagedPackets();
                    }
                    else
                    {
                        foreach (OutboundElement elem in kv.Value.Elems)
                        {
                            PutMessageBuffer(elem.Buffer);
                            PutOutboundElement(elem);
                        }
                        PutOutboundElementsContainer(kv.Value);
                    }
                }
                elemsByPeer.Clear();

                if (readErr is not null)
                {
                    if (Gvx.Wireguard.Tun.TunErrors.Is(readErr, Gvx.Wireguard.Tun.TunErrors.ErrTooManySegments))
                    {
                        LogVerbose($"Dropped some packets from multi-segment read: {readErr.Message}");
                        continue;
                    }
                    if (!IsClosed)
                    {
                        if (!Gvx.Wireguard.Tun.TunErrors.Is(readErr, Gvx.Wireguard.Tun.TunErrors.ErrClosed))
                        {
                            LogError($"Failed to read packet from TUN device: {readErr.Message}");
                        }
                        StartThread("wg-close", Close);
                    }
                    return;
                }
            }
        }
        finally
        {
            foreach (OutboundElement? elem in elems)
            {
                if (elem is not null)
                {
                    PutMessageBuffer(elem.Buffer);
                    PutOutboundElement(elem);
                }
            }
            LogVerbose("Routine: TUN reader - stopped");
            _stateStopping.Done();
            EncryptionQueue.Done();
        }
    }

    private void RoutineEncryption(int id)
    {
        Span<byte> nonce = stackalloc byte[ChaChaPoly.NonceSize];
        nonce.Clear();
        LogVerbose($"Routine: encryption worker {id} - started");
        while (EncryptionQueue.C.Receive(out OutboundContainer c))
        {
            int mtu = Mtu;
            foreach (OutboundElement elem in c.Elems)
            {
                Span<byte> buf = elem.Buffer;
                BinaryPrimitives.WriteUInt32LittleEndian(buf, Noise.MessageTransportType);
                BinaryPrimitives.WriteUInt32LittleEndian(buf[4..], elem.Keypair!.RemoteIndex);
                BinaryPrimitives.WriteUInt64LittleEndian(buf[8..], elem.Nonce);

                int paddingSize = CalculatePaddingSize(elem.PacketLen, mtu);
                buf.Slice(elem.PacketOff + elem.PacketLen, paddingSize).Clear();
                int plen = elem.PacketLen + paddingSize;

                BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], elem.Nonce);
                ReadOnlySpan<byte> plaintext = buf.Slice(Noise.MessageTransportHeaderSize, plen);
                elem.Keypair.Send.Seal(nonce, plaintext, buf.Slice(Noise.MessageTransportHeaderSize, plen + ChaChaPoly.TagSize));
                elem.PacketOff = 0;
                elem.PacketLen = Noise.MessageTransportHeaderSize + plen + ChaChaPoly.TagSize;
            }
            c.Gate.Unlock();
        }
        LogVerbose($"Routine: encryption worker {id} - stopped");
    }
}
