// Port of pkg/tcpip/network/internal/ip/duplicate_address_detection.go.

using System.Runtime.CompilerServices;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Network.Internal.Ip;

/// <summary>Sends duplicate address detection probes (ip.DADProtocol).</summary>
public interface IDADProtocol
{
    /// <summary>Sends a DAD probe for addr, carrying nonce when nonces are enabled.</summary>
    Error? SendDADMessage(Address addr, ReadOnlySpan<byte> nonce);
}

/// <summary>Options for <see cref="DAD"/> (ip.DADOptions).</summary>
public struct DADOptions
{
    public IClock Clock;

    /// <summary>The source of nonces.</summary>
    public Stream? SecureRNG;

    /// <summary>The nonce length; 0 disables nonces.</summary>
    public byte NonceSize;

    /// <summary>The probes added when a looped back probe asks to extend DAD.</summary>
    public byte ExtendDADTransmits;

    public IDADProtocol Protocol;
    public NICID NICID;
}

/// <summary>Whether DAD for an address was asked to extend (ip.extendRequest).</summary>
internal enum ExtendRequest
{
    NotRequested,
    Requested,
    Extended,
}

/// <summary>How <see cref="DAD.ExtendIfNonceEqualLocked"/> ended (ip.ExtendIfNonceEqualLockedDisposition).</summary>
public enum ExtendIfNonceEqualLockedDisposition : long
{
    Extended,
    AlreadyExtended,
    NoDADStateFound,
    NonceDisabled,
    NonceNotEqual,
}

/// <summary>
/// Duplicate address detection for a network protocol (ip.DAD). The caller
/// holds the protocol lock for the *Locked methods; timers take it themselves.
/// </summary>
public sealed class DAD
{
    // The DAD state of an address (dadState). Go copies a struct in and out of
    // the map; this class lives in the map and is only reached through it.
    internal sealed class DadState
    {
        internal byte[]? Nonce;
        internal ExtendRequest ExtendRequest;

        // Shared with the timer closure, as Go shares the *bool.
        internal StrongBox<bool> Done = null!;
        internal ITimer Timer = null!;
        internal readonly List<DADCompletionHandler> CompletionHandlers = [];
    }

    internal DADOptions _opts;
    internal DADConfigurations _configs;
    internal Lock _protocolMU = null!;
    internal Dictionary<Address, DadState>? _addresses;

    /// <summary>Initializes the DAD state; protocolMU guards it (Init).</summary>
    public void Init(Lock protocolMU, DADConfigurations configs, DADOptions opts)
    {
        if (_addresses is not null)
        {
            throw new InvalidOperationException("attempted to initialize DAD state twice");
        }
        if (opts.NonceSize != 0 && opts.ExtendDADTransmits == 0)
        {
            throw new InvalidOperationException($"given a non-zero value for NonceSize ({opts.NonceSize}) but zero for ExtendDADTransmits");
        }
        configs.Validate();
        _opts = opts;
        _configs = configs;
        _protocolMU = protocolMU;
        _addresses = [];
    }

    /// <summary>
    /// Re-initializes the fields a checkpoint does not save, after a restore
    /// (Restore): no address is under detection.
    /// </summary>
    /// <remarks>Precondition: protocolMU is held.</remarks>
    public void Restore(Lock protocolMU, Stream? secureRNG)
    {
        _protocolMU = protocolMU;
        _opts.SecureRNG = secureRNG;
        _addresses = [];
    }

    /// <summary>Starts DAD for addr unless it runs already; h runs on completion (CheckDuplicateAddressLocked).</summary>
    public DADCheckAddressDisposition CheckDuplicateAddressLocked(Address addr, DADCompletionHandler h)
    {
        if (_configs.DupAddrDetectTransmits == 0)
        {
            return DADCheckAddressDisposition.DADDisabled;
        }
        DADCheckAddressDisposition ret = DADCheckAddressDisposition.DADAlreadyRunning;
        if (!_addresses!.TryGetValue(addr, out DadState? s))
        {
            ret = DADCheckAddressDisposition.DADStarting;
            var closure = new TimerClosure(this, addr, _configs.DupAddrDetectTransmits);
            s = new DadState { Done = closure.Done };
            s.Timer = _opts.Clock.AfterFunc(default, closure.Fire);
        }
        s.CompletionHandlers.Add(h);
        _addresses[addr] = s;
        return ret;
    }

    // The variables the Go timer closure captures.
    private sealed class TimerClosure(DAD d, Address addr, byte remaining)
    {
        internal readonly StrongBox<bool> Done = new(false);
        internal byte _remaining = remaining;

        internal void Fire() => d.OnTimer(addr, Done, ref _remaining);
    }

    // The timer body of CheckDuplicateAddressLocked.
    private void OnTimer(Address addr, StrongBox<bool> done, ref byte remaining)
    {
        bool dadDone = remaining == 0;
        byte[]? nonce;
        lock (_protocolMU)
        {
            if (done.Value)
            {
                return;
            }
            if (!_addresses!.TryGetValue(addr, out DadState? st))
            {
                throw new InvalidOperationException($"dad: timer fired but missing state for {addr} on NIC({(int)_opts.NICID})");
            }
            if (dadDone && st.ExtendRequest == ExtendRequest.Requested)
            {
                dadDone = false;
                remaining = _opts.ExtendDADTransmits;
                st.ExtendRequest = ExtendRequest.Extended;
            }
            if (!dadDone && _opts.NonceSize != 0)
            {
                st.Nonce ??= new byte[_opts.NonceSize];
                _opts.SecureRNG!.ReadExactly(st.Nonce);
            }
            nonce = st.Nonce;
        }

        Error? err = null;
        if (!dadDone)
        {
            err = _opts.Protocol.SendDADMessage(addr, nonce);
        }

        DadState s;
        DADResult res;
        lock (_protocolMU)
        {
            if (done.Value)
            {
                return;
            }
            if (!_addresses!.TryGetValue(addr, out DadState? st))
            {
                throw new InvalidOperationException($"dad: timer fired but missing state for {addr} on NIC({(int)_opts.NICID})");
            }
            s = st;
            if (!dadDone && err is null)
            {
                remaining--;
                s.Timer.Reset(_configs.RetransmitTimer);
                return;
            }
            // Go sets done to false here; the state is gone either way.
            done.Value = false;
            s.Timer.Stop();
            _addresses.Remove(addr);
            res = err is null ? DADSucceeded.Instance : new DADError(err);
            foreach (DADCompletionHandler h in s.CompletionHandlers)
            {
                h(res);
            }
        }
    }

    /// <summary>Asks DAD for addr to extend when nonce matches the last probe (ExtendIfNonceEqualLocked).</summary>
    public ExtendIfNonceEqualLockedDisposition ExtendIfNonceEqualLocked(Address addr, ReadOnlySpan<byte> nonce)
    {
        if (!_addresses!.TryGetValue(addr, out DadState? s))
        {
            return ExtendIfNonceEqualLockedDisposition.NoDADStateFound;
        }
        if (_opts.NonceSize == 0)
        {
            return ExtendIfNonceEqualLockedDisposition.NonceDisabled;
        }
        if (s.ExtendRequest != ExtendRequest.NotRequested)
        {
            return ExtendIfNonceEqualLockedDisposition.AlreadyExtended;
        }
        if (s.Nonce is not null && nonce.SequenceEqual(s.Nonce))
        {
            s.ExtendRequest = ExtendRequest.Requested;
            return ExtendIfNonceEqualLockedDisposition.Extended;
        }
        return ExtendIfNonceEqualLockedDisposition.NonceNotEqual;
    }

    /// <summary>Stops DAD for addr and runs its handlers with reason (StopLocked).</summary>
    public void StopLocked(Address addr, DADResult reason)
    {
        if (!_addresses!.Remove(addr, out DadState? s))
        {
            return;
        }
        s.Done.Value = true;
        s.Timer.Stop();
        foreach (DADCompletionHandler h in s.CompletionHandlers)
        {
            h(reason);
        }
    }

    /// <summary>Sets the configurations; running DAD keeps its probe count (SetConfigsLocked).</summary>
    public void SetConfigsLocked(DADConfigurations c)
    {
        c.Validate();
        _configs = c;
    }
}
