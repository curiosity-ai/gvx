// Port of golang.zx2c4.com/wireguard/device/uapi.go (IpcGet, IpcSet, and
// their operations). IpcHandle, which serves a UAPI socket, is not ported:
// gvx drives devices only through IpcGet and IpcSet.

using System.Text;
using Gvx.Wireguard.Conn;

namespace Gvx.Wireguard;

/// <summary>A UAPI error with an errno code (IPCError).</summary>
public sealed class IPCError(long code, string message, Exception? inner = null)
    : Exception($"IPC error {code}: {message}", inner)
{
    /// <summary>The negated errno (ErrorCode).</summary>
    public long Code { get; } = code;
}

public sealed partial class Device
{
    private static IPCError IpcErrorf(long code, string message, Exception? inner = null) => new(code, message, inner);

    /// <summary>Returns the UAPI get text (IpcGet).</summary>
    public string IpcGet()
    {
        var buf = new StringBuilder();
        IpcMutex.RLock();
        try
        {
            NetMu.RLock();
            _staticIdentity.RLock();
            _peersMu.RLock();
            try
            {
                if (!_staticPrivateKey.IsZero())
                {
                    KeyLine(buf, "private_key", _staticPrivateKey.Bytes);
                }
                if (_netPort != 0)
                {
                    buf.Append("listen_port=").Append(_netPort).Append('\n');
                }
                if (_netFwmark != 0)
                {
                    buf.Append("fwmark=").Append(_netFwmark).Append('\n');
                }
                foreach (Peer peer in _keyMap.Values)
                {
                    peer.HandshakeState.Mutex.RLock();
                    KeyLine(buf, "public_key", peer.HandshakeState.RemoteStatic.Bytes);
                    KeyLine(buf, "preshared_key", peer.HandshakeState.PresharedKey.Bytes);
                    peer.HandshakeState.Mutex.RUnlock();
                    buf.Append("protocol_version=1\n");
                    IEndpoint? ep = peer.Endpoint;
                    if (ep is not null)
                    {
                        buf.Append("endpoint=").Append(ep.DstToString()).Append('\n');
                    }
                    long nano = peer.LastHandshakeNano;
                    long secs = nano / 1_000_000_000;
                    nano %= 1_000_000_000;
                    buf.Append("last_handshake_time_sec=").Append(secs).Append('\n');
                    buf.Append("last_handshake_time_nsec=").Append(nano).Append('\n');
                    buf.Append("tx_bytes=").Append(peer.TxBytes).Append('\n');
                    buf.Append("rx_bytes=").Append(peer.RxBytes).Append('\n');
                    buf.Append("persistent_keepalive_interval=").Append(peer.PersistentKeepaliveInterval).Append('\n');
                    AllowedIps.EntriesForPeer(peer, prefix =>
                    {
                        buf.Append("allowed_ip=").Append(prefix.ToString()).Append('\n');
                        return true;
                    });
                }
            }
            finally
            {
                _peersMu.RUnlock();
                _staticIdentity.RUnlock();
                NetMu.RUnlock();
            }
        }
        finally
        {
            IpcMutex.RUnlock();
        }
        return buf.ToString();
    }

    private static void KeyLine(StringBuilder buf, string prefix, ReadOnlySpan<byte> key)
    {
        buf.Append(prefix).Append('=');
        const string hex = "0123456789abcdef";
        foreach (byte b in key)
        {
            buf.Append(hex[b >> 4]).Append(hex[b & 0xf]);
        }
        buf.Append('\n');
    }

    private sealed class IpcSetPeer
    {
        public Peer? Peer;
        public bool Dummy;
        public bool Created;
        public bool PkaOn;
    }

    /// <summary>Applies UAPI set text (IpcSet); returns an IPCError or null.</summary>
    public Exception? IpcSet(string uapiConf)
    {
        IpcMutex.Lock();
        try
        {
            Exception? err = IpcSetLocked(uapiConf);
            if (err is not null)
            {
                LogError(err.Message);
            }
            return err;
        }
        finally
        {
            IpcMutex.Unlock();
        }
    }

    private Exception? IpcSetLocked(string text)
    {
        var peer = new IpcSetPeer();
        bool deviceConfig = true;
        int pos = 0;
        while (pos < text.Length)
        {
            int nl = text.IndexOf('\n', pos);
            int end = nl < 0 ? text.Length : nl;
            string line = text[pos..end];
            pos = nl < 0 ? text.Length : nl + 1;
            if (line.EndsWith('\r'))
            {
                line = line[..^1];
            }
            if (Encoding.UTF8.GetByteCount(line) > 64 * 1024)
            {
                return IpcErrorf(Ipc.IpcErrorIO, "failed to read input: bufio.Scanner: token too long");
            }
            if (line.Length == 0)
            {
                HandlePostConfig(peer);
                return null;
            }
            int eq = line.IndexOf('=');
            if (eq < 0)
            {
                return IpcErrorf(Ipc.IpcErrorProtocol, $"failed to parse line {GoText.Quote(line)}");
            }
            string key = line[..eq];
            string value = line[(eq + 1)..];
            Exception? err;
            if (key == "public_key")
            {
                deviceConfig = false;
                HandlePostConfig(peer);
                err = HandlePublicKeyLine(peer, value);
                if (err is not null)
                {
                    return err;
                }
                continue;
            }
            err = deviceConfig ? HandleDeviceLine(key, value) : HandlePeerLine(peer, key, value);
            if (err is not null)
            {
                return err;
            }
        }
        HandlePostConfig(peer);
        return null;
    }

    private Exception? HandleDeviceLine(string key, string value)
    {
        switch (key)
        {
            case "private_key":
                {
                    NoisePrivateKey sk = default;
                    Exception? err = sk.FromMaybeZeroHex(value);
                    if (err is not null)
                    {
                        return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to set private_key: {err.Message}", err);
                    }
                    LogVerbose("UAPI: Updating private key");
                    SetPrivateKey(sk);
                    sk.Clear();
                    return null;
                }
            case "listen_port":
                {
                    if (!GoText.TryParseUint(value, 10, 16, out ulong port, out string? perr))
                    {
                        return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to parse listen_port: {perr}");
                    }
                    LogVerbose("UAPI: Updating listen port");
                    NetMu.Lock();
                    _netPort = (ushort)port;
                    NetMu.Unlock();
                    Exception? err = BindUpdate();
                    if (err is not null)
                    {
                        return IpcErrorf(Ipc.IpcErrorPortInUse, $"failed to set listen_port: {err.Message}", err);
                    }
                    return null;
                }
            case "fwmark":
                {
                    if (!GoText.TryParseUint(value, 10, 32, out ulong mark, out string? perr))
                    {
                        return IpcErrorf(Ipc.IpcErrorInvalid, $"invalid fwmark: {perr}");
                    }
                    LogVerbose("UAPI: Updating fwmark");
                    Exception? err = BindSetMark((uint)mark);
                    if (err is not null)
                    {
                        return IpcErrorf(Ipc.IpcErrorPortInUse, $"failed to update fwmark: {err.Message}", err);
                    }
                    return null;
                }
            case "replace_peers":
                if (value != "true")
                {
                    return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to set replace_peers, invalid value: {value}");
                }
                LogVerbose("UAPI: Removing all peers");
                RemoveAllPeers();
                return null;
            default:
                return IpcErrorf(Ipc.IpcErrorInvalid, $"invalid UAPI device key: {key}");
        }
    }

    private void HandlePostConfig(IpcSetPeer peer)
    {
        if (peer.Peer is null || peer.Dummy)
        {
            return;
        }
        if (peer.Created)
        {
            peer.Peer.SetDisableRoaming(BrokenRoaming);
        }
        if (IsUp)
        {
            peer.Peer.Start();
            if (peer.PkaOn)
            {
                peer.Peer.SendKeepalive();
            }
            peer.Peer.SendStagedPackets();
        }
    }

    private Exception? HandlePublicKeyLine(IpcSetPeer peer, string value)
    {
        NoisePublicKey publicKey = default;
        Exception? err = publicKey.FromHex(value);
        if (err is not null)
        {
            return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to get peer by public key: {err.Message}", err);
        }
        _staticIdentity.RLock();
        peer.Dummy = _staticPublicKey.KeyEquals(publicKey);
        _staticIdentity.RUnlock();
        // Go keeps pkaOn from the previous peer section; so does the port.
        peer.Peer = peer.Dummy ? new Peer() : LookupPeer(publicKey);
        peer.Created = peer.Peer is null;
        if (peer.Created)
        {
            err = NewPeer(publicKey, out Peer? p);
            if (err is not null)
            {
                return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to create new peer: {err.Message}", err);
            }
            peer.Peer = p;
            LogVerbose($"{p} - UAPI: Created");
        }
        return null;
    }

    private Exception? HandlePeerLine(IpcSetPeer peer, string key, string value)
    {
        Peer p = peer.Peer!;
        switch (key)
        {
            case "update_only":
                if (value != "true")
                {
                    return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to set update only, invalid value: {value}");
                }
                if (peer.Created && !peer.Dummy)
                {
                    RemovePeer(p.HandshakeState.RemoteStatic);
                    peer.Peer = new Peer();
                    peer.Dummy = true;
                }
                return null;
            case "remove":
                if (value != "true")
                {
                    return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to set remove, invalid value: {value}");
                }
                if (!peer.Dummy)
                {
                    LogVerbose($"{p} - UAPI: Removing");
                    RemovePeer(p.HandshakeState.RemoteStatic);
                }
                peer.Peer = new Peer();
                peer.Dummy = true;
                return null;
            case "preshared_key":
                {
                    LogVerbose($"{p} - UAPI: Updating preshared key");
                    p.HandshakeState.Mutex.Lock();
                    Exception? err = p.HandshakeState.PresharedKey.FromHex(value);
                    p.HandshakeState.Mutex.Unlock();
                    if (err is not null)
                    {
                        return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to set preshared key: {err.Message}", err);
                    }
                    return null;
                }
            case "endpoint":
                {
                    LogVerbose($"{p} - UAPI: Updating endpoint");
                    IEndpoint endpoint;
                    try
                    {
                        endpoint = NetBind!.ParseEndpoint(value);
                    }
                    catch (FormatException e)
                    {
                        return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to set endpoint {value}: {e.Message}", e);
                    }
                    p.SetEndpointLocked(endpoint);
                    return null;
                }
            case "persistent_keepalive_interval":
                {
                    LogVerbose($"{p} - UAPI: Updating persistent keepalive interval");
                    if (!GoText.TryParseUint(value, 10, 16, out ulong secs, out string? perr))
                    {
                        return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to set persistent keepalive interval: {perr}");
                    }
                    uint old = p.SwapPersistentKeepaliveInterval((uint)secs);
                    peer.PkaOn = old == 0 && secs != 0;
                    return null;
                }
            case "replace_allowed_ips":
                LogVerbose($"{p} - UAPI: Removing all allowedips");
                if (value != "true")
                {
                    return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to replace allowedips, invalid value: {value}");
                }
                if (peer.Dummy)
                {
                    return null;
                }
                AllowedIps.RemoveByPeer(p);
                return null;
            case "allowed_ip":
                {
                    bool add = true;
                    string verb = "Adding";
                    if (value.Length > 0 && value[0] == '-')
                    {
                        add = false;
                        verb = "Removing";
                        value = value[1..];
                    }
                    LogVerbose($"{p} - UAPI: {verb} allowedip");
                    GoNetip.Prefix prefix;
                    try
                    {
                        prefix = GoNetip.ParsePrefix(value);
                    }
                    catch (GoNetipException e)
                    {
                        return IpcErrorf(Ipc.IpcErrorInvalid, $"failed to set allowed ip: {e.Message}", e);
                    }
                    if (peer.Dummy)
                    {
                        return null;
                    }
                    if (add)
                    {
                        AllowedIps.Insert(prefix, p);
                    }
                    else
                    {
                        AllowedIps.Remove(prefix, p);
                    }
                    return null;
                }
            case "protocol_version":
                if (value != "1")
                {
                    return IpcErrorf(Ipc.IpcErrorInvalid, $"invalid protocol version: {value}");
                }
                return null;
            default:
                return IpcErrorf(Ipc.IpcErrorInvalid, $"invalid UAPI peer key: {key}");
        }
    }
}

public sealed partial class Device
{
    internal string IpcGetPublicKeyForTest()
    {
        _staticIdentity.RLock();
        try
        {
            return Convert.ToHexStringLower(_staticPublicKey.Bytes);
        }
        finally
        {
            _staticIdentity.RUnlock();
        }
    }

    internal CookieChecker CookieCheckerForTest => _cookieChecker;

    internal Peer LookupPeerForTest()
    {
        _peersMu.RLock();
        try
        {
            return _keyMap.Values.Single();
        }
        finally
        {
            _peersMu.RUnlock();
        }
    }
}

public sealed partial class Peer
{
    internal uint HandshakeAttemptsForTest => (uint)Volatile.Read(ref _handshakeAttempts);

    internal bool ZeroKeyMaterialPendingForTest => _zeroKeyMaterial.IsPending;
}
